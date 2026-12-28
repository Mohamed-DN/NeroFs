// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The error model shared by every NeroFS crate.
//!
//! An [`Error`] carries a protocol-neutral [`ErrorKind`], a human-readable message and an optional
//! source error. Protocol crates map the kind to their own status codes (for example
//! `NFS3ERR_NOENT`, `STATUS_OBJECT_NAME_NOT_FOUND`); the message is for logs and operators, never
//! parsed by code.
//!
//! `From<std::io::Error>` always yields [`ErrorKind::Io`]. A host `ENOENT` while opening a journal
//! segment is a server fault, not a client-visible "not found"; code that means a client-visible
//! kind maps it explicitly (WP-1.1 ruling 4).

use std::borrow::Cow;
use std::error::Error as StdError;
use std::fmt;

/// Result type used across NeroFS crates.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Protocol-neutral category of an error.
///
/// Deliberately exhaustive: every protocol crate maps each kind with a full `match`, so adding a
/// kind fails to compile until every mapping decides what it means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// The named object does not exist.
    NotFound,
    /// An object with that name already exists.
    AlreadyExists,
    /// A directory was required but the object is not one.
    NotADirectory,
    /// The operation is not valid on a directory.
    IsADirectory,
    /// The directory still has entries.
    DirectoryNotEmpty,
    /// An argument is malformed or out of range.
    InvalidArgument,
    /// A name exceeds the allowed length.
    NameTooLong,
    /// No space is left on the device (`ENOSPC`, `NFS3ERR_NOSPC`).
    NoSpace,
    /// A quota limit of the dataset, the owner or the group is reached (`EDQUOT`,
    /// `NFS3ERR_DQUOT`, `PC-66`).
    QuotaExceeded,
    /// The dataset is read-only (by configuration or after a sticky fsync failure).
    ReadOnly,
    /// The caller lacks the access the mode bits require (POSIX `EACCES`, `NFS3ERR_ACCES`).
    PermissionDenied,
    /// The operation is reserved for the owner or uid 0 (POSIX `EPERM`, `NFS3ERR_PERM`): chown,
    /// chmod, setting times, the sticky-directory rule (MB-3, R-MB3-15).
    NotPermitted,
    /// A size, offset or write end above the largest file size of the format or the data plane
    /// (`EFBIG`, `NFS3ERR_FBIG`, B-P3-01).
    FileTooLarge,
    /// The link count of an inode is at its maximum (`EMLINK`, `NFS3ERR_MLINK`).
    TooManyLinks,
    /// A readdir cookie verifier does not belong to the directory (`NFS3ERR_BAD_COOKIE`).
    BadCookie,
    /// A handle refers to an object that no longer exists (for example a reused generation).
    Stale,
    /// The operation is not implemented or refused by design.
    Unsupported,
    /// Persisted data failed an integrity check.
    Corrupt,
    /// A persisted structure was written by a newer format or uses unknown incompatible features.
    UnsupportedFormat,
    /// The configuration is invalid.
    InvalidConfig,
    /// A required backend or remote tier is temporarily unreachable; retryable (`NFS3ERR_JUKEBOX`).
    Unavailable,
    /// Cross-device or cross-erase-domain link/rename refused (`EXDEV`, `NFS3ERR_XDEV`).
    CrossDevice,
    /// An I/O error from the host or a backend.
    Io,
}

impl ErrorKind {
    /// Stable human-readable name, used in log and error messages (not a metrics label).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not found",
            Self::AlreadyExists => "already exists",
            Self::NotADirectory => "not a directory",
            Self::IsADirectory => "is a directory",
            Self::DirectoryNotEmpty => "directory not empty",
            Self::InvalidArgument => "invalid argument",
            Self::NameTooLong => "name too long",
            Self::NoSpace => "no space",
            Self::QuotaExceeded => "quota exceeded",
            Self::ReadOnly => "read-only",
            Self::PermissionDenied => "permission denied",
            Self::NotPermitted => "operation not permitted",
            Self::FileTooLarge => "file too large",
            Self::TooManyLinks => "too many links",
            Self::BadCookie => "bad cookie",
            Self::Stale => "stale",
            Self::Unsupported => "unsupported",
            Self::Corrupt => "corrupt",
            Self::UnsupportedFormat => "unsupported format",
            Self::InvalidConfig => "invalid config",
            Self::Unavailable => "temporarily unavailable",
            Self::CrossDevice => "cross-device link",
            Self::Io => "i/o error",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A NeroFS error: kind, message and optional source.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    message: Cow<'static, str>,
    source: Option<Box<dyn StdError + Send + Sync + 'static>>,
}

impl Error {
    /// Creates an error of `kind` with a message.
    #[must_use]
    pub fn new(kind: ErrorKind, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            kind,
            message: message.into(),
            source: None,
        }
    }

    /// Attaches the underlying cause.
    #[must_use]
    pub fn with_source(mut self, source: impl StdError + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    /// The category of this error.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The human-readable message (without the kind prefix).
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// This error as [`ErrorKind::NoSpace`] if its cause is a full disk ([`Self::is_disk_full`]): for work
    /// that a full disk ends and that harms nothing else.
    #[must_use]
    pub fn telling_full_disk(self) -> Self {
        if self.kind == ErrorKind::NoSpace || !self.is_disk_full() {
            return self;
        }
        let text = format!("no room left on the disk: {}", self.message);
        Self::new(ErrorKind::NoSpace, text).with_source(self)
    }

    /// Whether it comes from a disk or a host quota that is full, whatever its kind says.
    #[must_use]
    pub fn is_disk_full(&self) -> bool {
        let mut next = self.source();
        while let Some(e) = next {
            let kind = e.downcast_ref::<std::io::Error>().map(std::io::Error::kind);
            if matches!(
                kind,
                Some(std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded)
            ) {
                return true;
            }
            next = e.source();
        }
        false
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.source
            .as_deref()
            .map(|s| s as &(dyn StdError + 'static))
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        // The OS text is in the source; repeating it here would print it twice in error chains.
        Self::new(ErrorKind::Io, "I/O operation failed").with_source(err)
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind};
    use std::error::Error as _;

    #[test]
    fn display_has_kind_and_message() {
        let e = Error::new(ErrorKind::NotFound, "inode 42");
        assert_eq!(e.to_string(), "not found: inode 42");
        assert_eq!(e.kind(), ErrorKind::NotFound);
        assert_eq!(e.message(), "inode 42");
        assert!(e.source().is_none());
    }

    #[test]
    fn a_full_disk_is_found_under_other_errors() {
        let full = |kind| Error::from(std::io::Error::from(kind));
        let e = full(std::io::ErrorKind::StorageFull);
        let e = Error::new(ErrorKind::Unavailable, "outer").with_source(e);
        assert!(e.is_disk_full());
        let told = e.telling_full_disk();
        assert_eq!(told.kind(), ErrorKind::NoSpace);
        assert!(told.message().contains("outer"), "{told}");
        assert_eq!(
            full(std::io::ErrorKind::Other).telling_full_disk().kind(),
            ErrorKind::Io
        );
        assert!(full(std::io::ErrorKind::QuotaExceeded).is_disk_full());
        assert!(!full(std::io::ErrorKind::NotFound).is_disk_full());
        assert!(!Error::new(ErrorKind::NoSpace, "ours").is_disk_full());
    }

    #[test]
    fn io_errors_always_map_to_io_kind() {
        for io_kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::AlreadyExists,
            std::io::ErrorKind::StorageFull,
        ] {
            let e = Error::from(std::io::Error::from(io_kind));
            assert_eq!(e.kind(), ErrorKind::Io, "{io_kind:?}");
            assert!(e.source().is_some());
        }
    }

    #[test]
    fn source_is_kept() {
        let e = Error::new(ErrorKind::Corrupt, "segment 7")
            .with_source(std::io::Error::other("crc mismatch"));
        assert_eq!(
            e.source().map(ToString::to_string).as_deref(),
            Some("crc mismatch")
        );
    }

    #[test]
    fn kind_names_are_unique() {
        let kinds = [
            ErrorKind::NotFound,
            ErrorKind::AlreadyExists,
            ErrorKind::NotADirectory,
            ErrorKind::IsADirectory,
            ErrorKind::DirectoryNotEmpty,
            ErrorKind::InvalidArgument,
            ErrorKind::NameTooLong,
            ErrorKind::NoSpace,
            ErrorKind::QuotaExceeded,
            ErrorKind::ReadOnly,
            ErrorKind::PermissionDenied,
            ErrorKind::NotPermitted,
            ErrorKind::FileTooLarge,
            ErrorKind::TooManyLinks,
            ErrorKind::BadCookie,
            ErrorKind::Stale,
            ErrorKind::Unsupported,
            ErrorKind::Corrupt,
            ErrorKind::UnsupportedFormat,
            ErrorKind::InvalidConfig,
            ErrorKind::Unavailable,
            ErrorKind::CrossDevice,
            ErrorKind::Io,
        ];
        let names: std::collections::HashSet<_> = kinds.iter().map(|k| k.as_str()).collect();
        assert_eq!(names.len(), kinds.len());
    }
}
