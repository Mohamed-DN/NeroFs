// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! NFSv3 wire types (RFC 1813): status codes, the VFS-to-`nfsstat3` table, attributes, weak cache
//! consistency data and the `sattr3` argument (WP-MB2: R-MB2-17, MB-2b).

use nerofs_core::ErrorKind;
use nerofs_core::id::DatasetId;
use nerofs_core::time::Timestamp;
use nerofs_vfs::{Attr, FileType, SetAttr, SetTime};

use crate::xdr::{XdrError, XdrReader, XdrWriter};

/// `nfsstat3` values.
pub mod stat {
    /// No error.
    pub const OK: u32 = 0;
    /// Not owner, or the operation is reserved for the owner or root.
    pub const PERM: u32 = 1;
    /// No such file or directory.
    pub const NOENT: u32 = 2;
    /// I/O error.
    pub const IO: u32 = 5;
    /// Permission denied.
    pub const ACCES: u32 = 13;
    /// File exists.
    pub const EXIST: u32 = 17;
    /// Cross-device link or rename.
    pub const XDEV: u32 = 18;
    /// Not a directory.
    pub const NOTDIR: u32 = 20;
    /// Is a directory.
    pub const ISDIR: u32 = 21;
    /// Invalid argument.
    pub const INVAL: u32 = 22;
    /// File too large.
    pub const FBIG: u32 = 27;
    /// No space left.
    pub const NOSPC: u32 = 28;
    /// Read-only file system (also: the dataset failed and is read-only until reopened).
    pub const ROFS: u32 = 30;
    /// Too many links.
    pub const MLINK: u32 = 31;
    /// Name too long.
    pub const NAMETOOLONG: u32 = 63;
    /// Directory not empty.
    pub const NOTEMPTY: u32 = 66;
    /// Quota limit reached.
    pub const DQUOT: u32 = 69;
    /// Stale file handle.
    pub const STALE: u32 = 70;
    /// Not a handle this server issued.
    pub const BADHANDLE: u32 = 10001;
    /// The SETATTR guard did not match.
    pub const NOT_SYNC: u32 = 10002;
    /// The readdir cookie verifier is not valid.
    pub const BAD_COOKIE: u32 = 10003;
    /// Operation not supported.
    pub const NOTSUPP: u32 = 10004;
    /// The reply buffer is too small for one entry.
    pub const TOOSMALL: u32 = 10005;
    /// Server fault.
    pub const SERVERFAULT: u32 = 10006;
    /// The object type is not supported by this procedure.
    pub const BADTYPE: u32 = 10007;
    /// Request initiated but cannot complete now; retry later (`NFS3ERR_JUKEBOX`).
    pub const JUKEBOX: u32 = 10008;
}

/// The one table from a VFS error to `nfsstat3` (R-MB2-17). Every `ErrorKind` is listed, so a
/// new kind is a compile error here and not a silent `SERVERFAULT`.
///
/// `XDEV` is not here: it is decided by the protocol layer before any VFS call (R-MB2-31).
#[must_use]
pub const fn status_of(kind: ErrorKind) -> u32 {
    match kind {
        ErrorKind::NotFound => stat::NOENT,
        ErrorKind::AlreadyExists => stat::EXIST,
        ErrorKind::NotADirectory => stat::NOTDIR,
        ErrorKind::IsADirectory => stat::ISDIR,
        ErrorKind::DirectoryNotEmpty => stat::NOTEMPTY,
        ErrorKind::InvalidArgument => stat::INVAL,
        ErrorKind::NameTooLong => stat::NAMETOOLONG,
        ErrorKind::NoSpace => stat::NOSPC,
        ErrorKind::QuotaExceeded => stat::DQUOT,
        // A sticky failure (journal, data plane, engine) answers ROFS on every mutation until
        // the dataset is reopened (B-P3-02).
        ErrorKind::ReadOnly => stat::ROFS,
        ErrorKind::PermissionDenied => stat::ACCES,
        ErrorKind::NotPermitted => stat::PERM,
        ErrorKind::FileTooLarge => stat::FBIG,
        ErrorKind::TooManyLinks => stat::MLINK,
        ErrorKind::BadCookie => stat::BAD_COOKIE,
        ErrorKind::Stale => stat::STALE,
        ErrorKind::Unsupported => stat::NOTSUPP,
        ErrorKind::Corrupt | ErrorKind::UnsupportedFormat | ErrorKind::Io => stat::IO,
        ErrorKind::InvalidConfig => stat::SERVERFAULT,
        // Remote tier temporarily offline; clients should retry (WP-2.2a).
        ErrorKind::Unavailable => stat::JUKEBOX,
        // Cross-device or cross-erase-domain link/rename refused (WP-2.4a, ADR-0014 D1).
        ErrorKind::CrossDevice => stat::XDEV,
    }
}

/// Longest file handle (`NFS3_FHSIZE`).
pub const FHSIZE: usize = 64;
/// Longest `filename3` the decoder accepts; the VFS answers `NAMETOOLONG` above 255 bytes.
pub const NAME_WIRE_MAX: usize = 1024;
/// Longest `nfspath3` the decoder accepts; the VFS answers `NAMETOOLONG` above 4096 bytes.
pub const PATH_WIRE_MAX: usize = 8192;
/// Largest read or write the server announces (FSINFO `rtmax` and `wtmax`, T-L6).
pub const MAX_XFER: u32 = 1024 * 1024;
/// Preferred directory reply size (FSINFO `dtpref`).
pub const DIR_PREF: u32 = 32 * 1024;
/// Length of the write verifier and of `cookieverf3`.
pub const VERF_LEN: usize = 8;

/// `ftype3` of a VFS file type.
#[must_use]
pub const fn ftype(t: FileType) -> u32 {
    match t {
        FileType::Regular => 1,
        FileType::Directory => 2,
        FileType::Symlink => 5,
        FileType::Socket => 6,
        FileType::Fifo => 7,
        FileType::BlockDevice => 3,
        FileType::CharDevice => 4,
    }
}

/// The write verifier (RFC 1813 `writeverf3`): the boot nonce of this server process mixed with
/// the dataset's write epoch, so it changes on every restart and after every new failure cause
/// (PC-72, B-P3-02).
#[must_use]
pub const fn write_verifier(boot: u64, epoch: u64) -> u64 {
    boot ^ epoch
}

/// The `fsid` a dataset reports.
#[must_use]
pub fn fsid_of(id: DatasetId) -> u64 {
    let b = id.to_bytes();
    let mut eight = [0u8; 8];
    for (dst, src) in eight.iter_mut().zip(b.iter()) {
        *dst = *src;
    }
    u64::from_be_bytes(eight)
}

/// Owner and group in place of the real ones, for a client that works as somebody else (`all_squash`): it then sees
/// what it works on as its own. Who may do what does not depend on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShownOwner {
    /// The id of the files, as user and as group.
    pub real: (u32, u32),
    /// What the client is told instead.
    pub shown: (u32, u32),
}

/// What an answer says about a file beyond its [`Attr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shown {
    /// The file system ([`fsid_of`]).
    pub fsid: u64,
    /// Other names for owner and group, if any.
    pub owner: Option<ShownOwner>,
}

impl From<u64> for Shown {
    fn from(fsid: u64) -> Self {
        Self { fsid, owner: None }
    }
}

impl Shown {
    fn owner_of(&self, a: &Attr) -> (u32, u32) {
        let Some(o) = &self.owner else {
            return (a.uid, a.gid);
        };
        (
            if a.uid == o.real.0 { o.shown.0 } else { a.uid },
            if a.gid == o.real.1 { o.shown.1 } else { a.gid },
        )
    }
}

fn secs32(t: Timestamp) -> u32 {
    u32::try_from(t.secs().clamp(0, i64::from(u32::MAX))).unwrap_or(0)
}

/// Writes an `nfstime3`.
pub fn put_time(w: &mut XdrWriter, t: Timestamp) {
    w.u32(secs32(t)).u32(t.subsec_nanos());
}

/// Writes a `fattr3`.
pub fn put_fattr(w: &mut XdrWriter, a: &Attr, shown: impl Into<Shown>) {
    let shown = shown.into();
    let (uid, gid) = shown.owner_of(a);
    w.u32(ftype(a.file_type))
        .u32(a.mode & 0o7777)
        .u32(a.nlink)
        .u32(uid)
        .u32(gid)
        .u64(a.size)
        .u64(a.size)
        .u32(0)
        .u32(0)
        .u64(shown.fsid)
        .u64(a.ino.get());
    put_time(w, a.atime);
    put_time(w, a.mtime);
    put_time(w, a.ctime);
}

/// Writes a `post_op_attr`.
pub fn put_post_op(w: &mut XdrWriter, a: Option<&Attr>, shown: impl Into<Shown>) {
    match a {
        Some(a) => {
            w.bool(true);
            put_fattr(w, a, shown);
        }
        None => {
            w.bool(false);
        }
    }
}

/// Weak cache consistency data (RFC 1813 §2.6).
///
/// `pre` is omitted (`None`, `pre_op_attr = FALSE` on the wire) rather than read outside the VFS
/// mutation lock, so concurrent mutations never produce mismatched pre-images (R-MB2-50, PC-60).
/// `post` is read right after the operation inside the same blocking call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Wcc {
    /// Before the operation (`None` when omitted).
    pub pre: Option<Attr>,
    /// After the operation.
    pub post: Option<Attr>,
}

/// Writes a `wcc_data`.
pub fn put_wcc(w: &mut XdrWriter, wcc: &Wcc, shown: impl Into<Shown>) {
    match &wcc.pre {
        Some(a) => {
            w.bool(true).u64(a.size);
            put_time(w, a.mtime);
            put_time(w, a.ctime);
        }
        None => {
            w.bool(false);
        }
    }
    put_post_op(w, wcc.post.as_ref(), shown);
}

/// Writes a `post_op_fh3`.
pub fn put_post_op_fh(w: &mut XdrWriter, fh: Option<&[u8]>) {
    match fh {
        Some(fh) => {
            w.bool(true).opaque(fh);
        }
        None => {
            w.bool(false);
        }
    }
}

/// A decoded `sattr3`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Sattr {
    /// `mode`.
    pub mode: Option<u32>,
    /// `uid`.
    pub uid: Option<u32>,
    /// `gid`.
    pub gid: Option<u32>,
    /// `size`.
    pub size: Option<u64>,
    /// `atime`.
    pub atime: Option<SetTime>,
    /// `mtime`.
    pub mtime: Option<SetTime>,
}

impl Sattr {
    /// The VFS form.
    #[must_use]
    pub const fn to_set_attr(self) -> SetAttr {
        SetAttr {
            size: self.size,
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            atime: self.atime,
            mtime: self.mtime,
        }
    }

    /// Whether anything but the mode is set (what CREATE applies after creating).
    #[must_use]
    pub const fn has_more_than_mode(&self) -> bool {
        self.uid.is_some()
            || self.gid.is_some()
            || self.size.is_some()
            || self.atime.is_some()
            || self.mtime.is_some()
    }
}

fn opt_u32(r: &mut XdrReader<'_>) -> Result<Option<u32>, XdrError> {
    Ok(if r.bool()? { Some(r.u32()?) } else { None })
}

fn set_time(r: &mut XdrReader<'_>) -> Result<Option<SetTime>, XdrError> {
    match r.u32()? {
        0 => Ok(None),
        1 => Ok(Some(SetTime::Now)),
        2 => {
            let secs = r.u32()?;
            let nanos = r.u32()?;
            Timestamp::new(i64::from(secs), nanos)
                .map(|t| Some(SetTime::At(t)))
                .ok_or(XdrError::BadEnum(nanos))
        }
        other => Err(XdrError::BadEnum(other)),
    }
}

/// Reads a `sattr3`.
///
/// # Errors
///
/// An XDR error for truncation, a bad boolean or time discriminant, or nanoseconds of a second
/// or more.
pub fn read_sattr(r: &mut XdrReader<'_>) -> Result<Sattr, XdrError> {
    let mode = opt_u32(r)?;
    let uid = opt_u32(r)?;
    let gid = opt_u32(r)?;
    let size = if r.bool()? { Some(r.u64()?) } else { None };
    let atime = set_time(r)?;
    let mtime = set_time(r)?;
    Ok(Sattr {
        mode,
        uid,
        gid,
        size,
        atime,
        mtime,
    })
}

/// Reads a `diropargs3` after its handle was read: the name.
///
/// # Errors
///
/// An XDR error.
pub fn read_name<'a>(r: &mut XdrReader<'a>) -> Result<&'a [u8], XdrError> {
    r.string(NAME_WIRE_MAX)
}

#[cfg(test)]
mod tests {
    use nerofs_core::ErrorKind;
    use nerofs_core::id::{Generation, InodeId};
    use nerofs_core::time::Timestamp;
    use nerofs_vfs::{Attr, FileType};

    use super::{
        Shown, ShownOwner, Wcc, put_fattr, put_post_op, put_wcc, read_sattr, stat, status_of,
        write_verifier,
    };
    use crate::xdr::{XdrReader, XdrWriter};

    fn attr() -> Attr {
        let t = |s| Timestamp::new(s, 5).unwrap();
        Attr {
            ino: InodeId::new(9).unwrap(),
            file_type: FileType::Regular,
            mode: 0o100_644,
            uid: 1000,
            gid: 100,
            size: 4096,
            nlink: 2,
            generation: Generation::new(3),
            change: 1,
            parent: None,
            atime: t(10),
            mtime: t(20),
            ctime: t(30),
            btime: t(1),
            rdev: None,
        }
    }

    #[test]
    fn the_status_table_is_the_documented_one() {
        let table = [
            (ErrorKind::NotFound, stat::NOENT),
            (ErrorKind::AlreadyExists, stat::EXIST),
            (ErrorKind::NotADirectory, stat::NOTDIR),
            (ErrorKind::IsADirectory, stat::ISDIR),
            (ErrorKind::DirectoryNotEmpty, stat::NOTEMPTY),
            (ErrorKind::InvalidArgument, stat::INVAL),
            (ErrorKind::NameTooLong, stat::NAMETOOLONG),
            (ErrorKind::NoSpace, stat::NOSPC),
            (ErrorKind::QuotaExceeded, stat::DQUOT),
            (ErrorKind::ReadOnly, stat::ROFS),
            (ErrorKind::PermissionDenied, stat::ACCES),
            (ErrorKind::NotPermitted, stat::PERM),
            (ErrorKind::FileTooLarge, stat::FBIG),
            (ErrorKind::TooManyLinks, stat::MLINK),
            (ErrorKind::BadCookie, stat::BAD_COOKIE),
            (ErrorKind::Stale, stat::STALE),
            (ErrorKind::Unsupported, stat::NOTSUPP),
            (ErrorKind::Corrupt, stat::IO),
            (ErrorKind::UnsupportedFormat, stat::IO),
            (ErrorKind::InvalidConfig, stat::SERVERFAULT),
            (ErrorKind::Unavailable, stat::JUKEBOX),
            (ErrorKind::CrossDevice, stat::XDEV),
            (ErrorKind::Io, stat::IO),
        ];
        for (kind, code) in table {
            assert_eq!(status_of(kind), code, "{kind:?}");
        }
    }

    #[test]
    fn fattr3_golden() {
        let mut w = XdrWriter::new();
        put_fattr(&mut w, &attr(), 0x0102_0304_0506_0708);
        let b = w.finish().unwrap();
        assert_eq!(b.len(), 84);
        let mut r = XdrReader::new(&b);
        assert_eq!(r.u32().unwrap(), 1, "type");
        assert_eq!(r.u32().unwrap(), 0o644, "mode without the type bits");
        assert_eq!(r.u32().unwrap(), 2, "nlink");
        assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (1000, 100));
        assert_eq!((r.u64().unwrap(), r.u64().unwrap()), (4096, 4096));
        assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (0, 0), "rdev");
        assert_eq!(r.u64().unwrap(), 0x0102_0304_0506_0708, "fsid");
        assert_eq!(r.u64().unwrap(), 9, "fileid");
        for want in [10, 20, 30] {
            assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (want, 5));
        }
        r.finish().unwrap();
    }

    #[test]
    fn wcc_and_post_op_golden() {
        let mut w = XdrWriter::new();
        put_wcc(&mut w, &Wcc::default(), 1);
        assert_eq!(w.finish().unwrap(), [0; 8]);
        let mut w = XdrWriter::new();
        put_wcc(
            &mut w,
            &Wcc {
                pre: Some(attr()),
                post: Some(attr()),
            },
            1,
        );
        let b = w.finish().unwrap();
        // pre_op_attr: 4 + 8 + 8 + 8, post_op_attr: 4 + 84.
        assert_eq!(b.len(), 4 + 24 + 4 + 84);
        let mut w = XdrWriter::new();
        put_post_op(&mut w, None, 1);
        assert_eq!(w.finish().unwrap(), [0; 4]);
    }

    #[test]
    fn sattr3_decodes_every_field() {
        let mut w = XdrWriter::new();
        w.bool(true).u32(0o640);
        w.bool(true).u32(7);
        w.bool(false);
        w.bool(true).u64(10);
        w.u32(2).u32(100).u32(7);
        w.u32(1);
        let b = w.finish().unwrap();
        let mut r = XdrReader::new(&b);
        let s = read_sattr(&mut r).unwrap();
        r.finish().unwrap();
        assert_eq!(
            (s.mode, s.uid, s.gid, s.size),
            (Some(0o640), Some(7), None, Some(10))
        );
        assert!(matches!(s.atime, Some(nerofs_vfs::SetTime::At(_))));
        assert_eq!(s.mtime, Some(nerofs_vfs::SetTime::Now));
        // Nanoseconds of a second or more, and an unknown discriminant, are refused.
        let mut w = XdrWriter::new();
        w.bool(false).bool(false).bool(false).bool(false);
        w.u32(2).u32(1).u32(1_000_000_000).u32(0);
        let b = w.finish().unwrap();
        assert!(read_sattr(&mut XdrReader::new(&b)).is_err());
        let mut w = XdrWriter::new();
        w.bool(false).bool(false).bool(false).bool(false);
        w.u32(3).u32(0);
        let b = w.finish().unwrap();
        assert!(read_sattr(&mut XdrReader::new(&b)).is_err());
    }

    #[test]
    fn the_verifier_changes_with_the_nonce_and_the_epoch() {
        let v = write_verifier(0x1234, 0x0100);
        assert_ne!(v, write_verifier(0x1235, 0x0100));
        assert_ne!(v, write_verifier(0x1234, 0x0101));
        assert_ne!(v, write_verifier(0x1234, 0x0200));
    }

    /// Hand-computed RFC 1813 `fattr3` (84 bytes) for `attr()` with `fsid = 0x0102030405060708`.
    const GOLDEN_FATTR: [u8; 84] = [
        0, 0, 0, 1, // type = NF3REG (1)
        0, 0, 0x01, 0xa4, // mode = 0o644 (420)
        0, 0, 0, 2, // nlink = 2
        0, 0, 0x03, 0xe8, // uid = 1000
        0, 0, 0, 100, // gid = 100
        0, 0, 0, 0, 0, 0, 0x10, 0x00, // size = 4096
        0, 0, 0, 0, 0, 0, 0x10, 0x00, // used = 4096
        0, 0, 0, 0, 0, 0, 0, 0, // rdev = (0, 0)
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // fsid
        0, 0, 0, 0, 0, 0, 0, 9, // fileid = 9
        0, 0, 0, 10, 0, 0, 0, 5, // atime = (10, 5)
        0, 0, 0, 20, 0, 0, 0, 5, // mtime = (20, 5)
        0, 0, 0, 30, 0, 0, 0, 5, // ctime = (30, 5)
    ];

    #[test]
    fn golden_byte_vectors_for_nfs3_wire_shapes() {
        let fsid = 0x0102_0304_0506_0708;

        // 1. fattr3 exact bytes.
        let mut w = XdrWriter::new();
        put_fattr(&mut w, &attr(), fsid);
        assert_eq!(w.finish().unwrap(), GOLDEN_FATTR);

        // Another owner is shown only in place of the ids it stands for, each on its own.
        for (real, uid, gid) in [
            ((1000, 100), 991, 92),
            ((1000, 7), 991, 100),
            ((7, 100), 1000, 92),
        ] {
            let owner = Some(ShownOwner {
                real,
                shown: (991, 92),
            });
            let mut w = XdrWriter::new();
            put_fattr(&mut w, &attr(), Shown { fsid, owner });
            let mut expect = GOLDEN_FATTR;
            expect[12..16].copy_from_slice(&u32::to_be_bytes(uid));
            expect[16..20].copy_from_slice(&u32::to_be_bytes(gid));
            assert_eq!(w.finish().unwrap(), expect);
        }

        // 2. post_op_attr (present and absent).
        let mut w = XdrWriter::new();
        put_post_op(&mut w, Some(&attr()), fsid);
        let mut expect_post = vec![0, 0, 0, 1];
        expect_post.extend_from_slice(&GOLDEN_FATTR);
        assert_eq!(w.finish().unwrap(), expect_post);

        let mut w = XdrWriter::new();
        put_post_op(&mut w, None, fsid);
        assert_eq!(w.finish().unwrap(), [0, 0, 0, 0]);

        // 3. wcc_data: absent/absent, absent/present (production shape, R-MB2-50), present/absent.
        let mut w = XdrWriter::new();
        put_wcc(&mut w, &Wcc::default(), fsid);
        assert_eq!(w.finish().unwrap(), [0, 0, 0, 0, 0, 0, 0, 0]);

        let mut w = XdrWriter::new();
        put_wcc(
            &mut w,
            &Wcc {
                pre: None,
                post: Some(attr()),
            },
            fsid,
        );
        let mut expect_wcc = vec![0, 0, 0, 0]; // pre_op_attr = FALSE
        expect_wcc.extend_from_slice(&expect_post);
        assert_eq!(w.finish().unwrap(), expect_wcc);

        let mut w = XdrWriter::new();
        put_wcc(
            &mut w,
            &Wcc {
                pre: Some(attr()),
                post: None,
            },
            fsid,
        );
        let expect_pre_only: [u8; 32] = [
            0, 0, 0, 1, // pre_op_attr = TRUE
            0, 0, 0, 0, 0, 0, 0x10, 0x00, // size = 4096
            0, 0, 0, 20, 0, 0, 0, 5, // mtime = (20, 5)
            0, 0, 0, 30, 0, 0, 0, 5, // ctime = (30, 5)
            0, 0, 0, 0, // post_op_attr = FALSE
        ];
        assert_eq!(w.finish().unwrap(), expect_pre_only);

        // 4. post_op_fh3 (present with padding, absent).
        let mut w = XdrWriter::new();
        super::put_post_op_fh(&mut w, Some(b"abcde"));
        assert_eq!(
            w.finish().unwrap(),
            [
                0, 0, 0, 1, // handle_follows = TRUE
                0, 0, 0, 5, // len = 5
                b'a', b'b', b'c', b'd', b'e', 0, 0, 0, // padded to 4-byte boundary
            ]
        );
        let mut w = XdrWriter::new();
        super::put_post_op_fh(&mut w, None);
        assert_eq!(w.finish().unwrap(), [0, 0, 0, 0]);
    }
}
