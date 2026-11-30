// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Client-supplied paths below a data-plane root, validated before any syscall (WP-1.4 ruling 8,
//! `THREAT_MODEL.md` TM-PT-01).
//!
//! A [`RelPath`] is a sequence of names separated by single `/`. Names are bytes (Linux file
//! names need not be UTF-8). `..` is never resolved, lexically or otherwise: the VFS walks to a
//! parent by inode, so the plane never needs it, and a path that contains it is refused.

use std::fmt;

use nerofs_core::{Error, ErrorKind, Result};

/// Longest name (one path component) in bytes, as Linux `NAME_MAX`.
pub const NAME_MAX: usize = 255;

/// Longest path in bytes, as Linux `PATH_MAX` without the terminating NUL.
pub const PATH_MAX: usize = 4095;

/// A validated path relative to a data-plane root.
///
/// Invariants: no NUL byte, no leading `/`, no empty component (`//`, trailing `/`), no `.` or
/// `..` component, every component at most [`NAME_MAX`] bytes, the whole path at most
/// [`PATH_MAX`] bytes. The root itself is [`RelPath::root`] (no components).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RelPath {
    bytes: Vec<u8>,
}

impl RelPath {
    /// The root directory of the plane.
    #[must_use]
    pub const fn root() -> Self {
        Self { bytes: Vec::new() }
    }

    /// Validates a client path.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NameTooLong`] for a component over [`NAME_MAX`] or a path over [`PATH_MAX`]
    /// bytes; [`ErrorKind::InvalidArgument`] for an empty path, a NUL byte, an absolute path, an
    /// empty component, `.` or `..`.
    pub fn new(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Err(invalid("empty path (the root is RelPath::root)"));
        }
        if bytes.len() > PATH_MAX {
            return Err(Error::new(
                ErrorKind::NameTooLong,
                format!("path of {} bytes exceeds {PATH_MAX}", bytes.len()),
            ));
        }
        if bytes.contains(&0) {
            return Err(invalid("path contains a NUL byte"));
        }
        if bytes.first() == Some(&b'/') {
            return Err(invalid("absolute paths are not allowed"));
        }
        for name in bytes.split(|b| *b == b'/') {
            validate_name(name)?;
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// Whether this is the root.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The path bytes (empty for the root).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The names, outermost first (none for the root).
    pub fn components(&self) -> impl Iterator<Item = &[u8]> {
        self.bytes.split(|b| *b == b'/').filter(|c| !c.is_empty())
    }

    /// The parent path bytes (empty for a name directly below the root) and the last name, or
    /// `None` for the root.
    #[must_use]
    pub fn split_last(&self) -> Option<(&[u8], &[u8])> {
        if self.is_root() {
            return None;
        }
        let mut parts = self.bytes.rsplitn(2, |b| *b == b'/');
        let name = parts.next()?;
        let parent = parts.next().unwrap_or(&[]);
        Some((parent, name))
    }

    /// This path with `name` appended.
    ///
    /// # Errors
    ///
    /// As [`validate_name`], and [`ErrorKind::NameTooLong`] when the result exceeds
    /// [`PATH_MAX`].
    pub fn join(&self, name: &[u8]) -> Result<Self> {
        validate_name(name)?;
        let mut bytes = Vec::with_capacity(self.bytes.len() + 1 + name.len());
        bytes.extend_from_slice(&self.bytes);
        if !bytes.is_empty() {
            bytes.push(b'/');
        }
        bytes.extend_from_slice(name);
        if bytes.len() > PATH_MAX {
            return Err(Error::new(
                ErrorKind::NameTooLong,
                format!("path of {} bytes exceeds {PATH_MAX}", bytes.len()),
            ));
        }
        Ok(Self { bytes })
    }
}

impl fmt::Debug for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RelPath({:?})", String::from_utf8_lossy(&self.bytes))
    }
}

impl TryFrom<&str> for RelPath {
    type Error = Error;

    fn try_from(s: &str) -> Result<Self> {
        Self::new(s.as_bytes())
    }
}

/// Validates one name (a single path component).
///
/// # Errors
///
/// [`ErrorKind::NameTooLong`] above [`NAME_MAX`] bytes; [`ErrorKind::InvalidArgument`] for an
/// empty name, `.`, `..`, or a name containing `/` or NUL.
pub fn validate_name(name: &[u8]) -> Result<()> {
    if name.is_empty() {
        return Err(invalid("empty path component"));
    }
    if name.len() > NAME_MAX {
        return Err(Error::new(
            ErrorKind::NameTooLong,
            format!("name of {} bytes exceeds {NAME_MAX}", name.len()),
        ));
    }
    if name == b"." || name == b".." {
        return Err(invalid("`.` and `..` are not allowed as names"));
    }
    if name.contains(&b'/') || name.contains(&0) {
        return Err(invalid("a name may not contain `/` or NUL"));
    }
    Ok(())
}

fn invalid(message: &'static str) -> Error {
    Error::new(ErrorKind::InvalidArgument, message)
}

#[cfg(test)]
mod tests {
    use nerofs_core::ErrorKind;

    use super::{NAME_MAX, PATH_MAX, RelPath, validate_name};

    fn kind(p: &[u8]) -> Option<ErrorKind> {
        RelPath::new(p).err().map(|e| e.kind())
    }

    #[test]
    fn accepts_plain_relative_paths() {
        for p in [
            &b"a"[..],
            b"a/b",
            b"a/b/c.txt",
            b"..a",
            b"a..",
            b"...",
            b".hidden",
            b"\xff\xfe",
        ] {
            let r = RelPath::new(p).unwrap();
            assert_eq!(r.as_bytes(), p);
            assert!(!r.is_root());
        }
    }

    #[test]
    fn rejects_hostile_paths_with_the_right_kind() {
        let inv = Some(ErrorKind::InvalidArgument);
        assert_eq!(kind(b""), inv);
        assert_eq!(kind(b"/"), inv);
        assert_eq!(kind(b"/etc/passwd"), inv);
        assert_eq!(kind(b".."), inv);
        assert_eq!(kind(b"../x"), inv);
        assert_eq!(kind(b"a/../../x"), inv);
        assert_eq!(kind(b"a/.."), inv);
        assert_eq!(kind(b"."), inv);
        assert_eq!(kind(b"./a"), inv);
        assert_eq!(kind(b"a/./b"), inv);
        assert_eq!(kind(b"a//b"), inv);
        assert_eq!(kind(b"a/"), inv);
        assert_eq!(kind(b"a\0b"), inv);
        assert_eq!(kind(b"\0"), inv);
        let long_name = vec![b'n'; NAME_MAX + 1];
        assert_eq!(kind(&long_name), Some(ErrorKind::NameTooLong));
        assert!(RelPath::new(&long_name[..NAME_MAX]).is_ok());
        let mut long_path = Vec::new();
        while long_path.len() <= PATH_MAX {
            long_path.extend_from_slice(b"abcdefg/");
        }
        long_path.extend_from_slice(b"x");
        assert_eq!(kind(&long_path), Some(ErrorKind::NameTooLong));
        // Over-long input with a NUL is refused for its length first, before any scan.
        let mut both = vec![b'a'; PATH_MAX + 1];
        both[0] = 0;
        assert_eq!(kind(&both), Some(ErrorKind::NameTooLong));
    }

    #[test]
    fn split_and_components() {
        let r = RelPath::try_from("a/b/c").unwrap();
        assert_eq!(r.split_last(), Some((&b"a/b"[..], &b"c"[..])));
        assert_eq!(r.components().collect::<Vec<_>>(), vec![b"a", b"b", b"c"]);
        let r = RelPath::try_from("top").unwrap();
        assert_eq!(r.split_last(), Some((&b""[..], &b"top"[..])));
        assert_eq!(RelPath::root().split_last(), None);
        assert_eq!(RelPath::root().components().count(), 0);
    }

    #[test]
    fn join_validates_the_name() {
        let r = RelPath::root().join(b"a").unwrap().join(b"b").unwrap();
        assert_eq!(r.as_bytes(), b"a/b");
        assert_eq!(
            r.join(b"..").unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            r.join(b"x/y").unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            validate_name(b"").unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        let mut deep = RelPath::root();
        let name = vec![b'd'; NAME_MAX];
        let mut last = Ok(());
        for _ in 0..20 {
            match deep.join(&name) {
                Ok(p) => deep = p,
                Err(e) => {
                    last = Err(e.kind());
                    break;
                }
            }
        }
        assert_eq!(last, Err(ErrorKind::NameTooLong));
        assert!(format!("{deep:?}").starts_with("RelPath(\"ddd"));
    }
}
