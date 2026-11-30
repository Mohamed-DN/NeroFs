// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The one explicit table from host `errno` values to [`ErrorKind`] (WP-1.4 ruling 9).
//!
//! `From<std::io::Error>` always yields [`ErrorKind::Io`] (R-1.1-4), so this crate never uses it on
//! a host call: every error goes through [`io_error`] or `errno_error`, which keep the host error
//! as the source and pick the kind from the table below.

use std::io;

use nerofs_core::{Error, ErrorKind};

/// Where a host error came from; the same `errno` can mean different things.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    /// Resolving a client path: `ELOOP` (a symlink) and `EXDEV` (`RESOLVE_BENEATH` escape) are
    /// refusals, reported as [`ErrorKind::PermissionDenied`].
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Resolve,
    /// `renameat`: `EXDEV` means the root spans two filesystems ([`ErrorKind::Unsupported`]).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Rename,
    /// Any other host call.
    Other,
}

/// The kind for a host `errno`.
#[cfg(target_os = "linux")]
pub(crate) fn kind_of(errno: rustix::io::Errno, stage: Stage) -> ErrorKind {
    use rustix::io::Errno;
    match errno {
        Errno::NOENT => ErrorKind::NotFound,
        Errno::EXIST => ErrorKind::AlreadyExists,
        Errno::NOTDIR => ErrorKind::NotADirectory,
        Errno::ISDIR => ErrorKind::IsADirectory,
        Errno::NOTEMPTY => ErrorKind::DirectoryNotEmpty,
        Errno::INVAL | Errno::FBIG => ErrorKind::InvalidArgument,
        Errno::NAMETOOLONG => ErrorKind::NameTooLong,
        Errno::NOSPC | Errno::DQUOT | Errno::MLINK => ErrorKind::NoSpace,
        Errno::ROFS => ErrorKind::ReadOnly,
        Errno::ACCESS | Errno::PERM | Errno::LOOP => ErrorKind::PermissionDenied,
        Errno::XDEV if stage == Stage::Rename => ErrorKind::Unsupported,
        Errno::XDEV => ErrorKind::PermissionDenied,
        Errno::STALE => ErrorKind::Stale,
        Errno::NOSYS | Errno::OPNOTSUPP => ErrorKind::Unsupported,
        _ => ErrorKind::Io,
    }
}

/// An error for a failed host call that reported `errno`.
#[cfg(target_os = "linux")]
pub(crate) fn errno_error(op: &'static str, errno: rustix::io::Errno, stage: Stage) -> Error {
    use rustix::io::Errno;
    let kind = kind_of(errno, stage);
    let message =
        if kind == ErrorKind::PermissionDenied && matches!(errno, Errno::LOOP | Errno::XDEV) {
            format!("{op} refused: the path crosses a symlink or leaves the root")
        } else {
            format!("{op} failed")
        };
    Error::new(kind, message).with_source(errno)
}

#[cfg(target_os = "linux")]
fn kind_of_io(err: &io::Error, stage: Stage) -> ErrorKind {
    rustix::io::Errno::from_io_error(err).map_or(ErrorKind::Io, |e| kind_of(e, stage))
}

#[cfg(not(target_os = "linux"))]
fn kind_of_io(_err: &io::Error, _stage: Stage) -> ErrorKind {
    ErrorKind::Io
}

/// An error for a failed host call reported as a `std::io::Error` (the table applies to its raw
/// OS error; an error without one is [`ErrorKind::Io`]).
pub(crate) fn io_error(op: &'static str, err: io::Error, stage: Stage) -> Error {
    let kind = kind_of_io(&err, stage);
    Error::new(kind, format!("{op} failed")).with_source(err)
}

/// An error for a failed sync reported as a `std::io::Error`. `EROFS` is [`ErrorKind::Io`] here
/// (the message says the filesystem is read-only), so [`ErrorKind::ReadOnly`] from a sync always
/// means "refused because of an earlier failure" (review nit M-8).
pub(crate) fn sync_io_error(op: &'static str, err: io::Error) -> Error {
    if kind_of_io(&err, Stage::Other) == ErrorKind::ReadOnly {
        return Error::new(
            ErrorKind::Io,
            format!("{op} failed: the host filesystem is read-only"),
        )
        .with_source(err);
    }
    io_error(op, err, Stage::Other)
}

/// As [`sync_io_error`], for an `errno`.
#[cfg(target_os = "linux")]
pub(crate) fn sync_errno_error(op: &'static str, errno: rustix::io::Errno) -> Error {
    if kind_of(errno, Stage::Other) == ErrorKind::ReadOnly {
        return Error::new(
            ErrorKind::Io,
            format!("{op} failed: the host filesystem is read-only"),
        )
        .with_source(errno);
    }
    errno_error(op, errno, Stage::Other)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use nerofs_core::ErrorKind;
    use rustix::io::Errno;

    use super::{Stage, errno_error, io_error, kind_of};

    #[test]
    fn table_maps_every_listed_errno() {
        let table = [
            (Errno::NOENT, ErrorKind::NotFound),
            (Errno::EXIST, ErrorKind::AlreadyExists),
            (Errno::NOTDIR, ErrorKind::NotADirectory),
            (Errno::ISDIR, ErrorKind::IsADirectory),
            (Errno::NOTEMPTY, ErrorKind::DirectoryNotEmpty),
            (Errno::INVAL, ErrorKind::InvalidArgument),
            (Errno::FBIG, ErrorKind::InvalidArgument),
            (Errno::NAMETOOLONG, ErrorKind::NameTooLong),
            (Errno::NOSPC, ErrorKind::NoSpace),
            (Errno::DQUOT, ErrorKind::NoSpace),
            (Errno::MLINK, ErrorKind::NoSpace),
            (Errno::ROFS, ErrorKind::ReadOnly),
            (Errno::ACCESS, ErrorKind::PermissionDenied),
            (Errno::PERM, ErrorKind::PermissionDenied),
            (Errno::LOOP, ErrorKind::PermissionDenied),
            (Errno::XDEV, ErrorKind::PermissionDenied),
            (Errno::STALE, ErrorKind::Stale),
            (Errno::NOSYS, ErrorKind::Unsupported),
            (Errno::OPNOTSUPP, ErrorKind::Unsupported),
            (Errno::IO, ErrorKind::Io),
            (Errno::BADF, ErrorKind::Io),
            (Errno::AGAIN, ErrorKind::Io),
        ];
        for (errno, kind) in table {
            assert_eq!(kind_of(errno, Stage::Resolve), kind, "{errno:?}");
        }
        assert_eq!(kind_of(Errno::XDEV, Stage::Rename), ErrorKind::Unsupported);
        assert_eq!(
            kind_of(Errno::XDEV, Stage::Other),
            ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn io_errors_use_the_table_not_from() {
        let e = io_error(
            "fsync",
            std::io::Error::from_raw_os_error(Errno::NOSPC.raw_os_error()),
            Stage::Other,
        );
        assert_eq!(e.kind(), ErrorKind::NoSpace);
        let e = io_error("write", std::io::Error::other("no errno"), Stage::Other);
        assert_eq!(e.kind(), ErrorKind::Io);
    }

    #[test]
    fn refusals_say_why() {
        let e = errno_error("open", Errno::LOOP, Stage::Resolve);
        assert_eq!(e.kind(), ErrorKind::PermissionDenied);
        assert!(e.message().contains("symlink"), "{e}");
        assert_eq!(
            errno_error("open", Errno::NOENT, Stage::Resolve).message(),
            "open failed"
        );
    }
}
