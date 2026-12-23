// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The socket files of the admin channel (ADR-0020) and of the view (ADR-0022): made in a directory that
//! no other user can change, and only by one server at a time.

use std::fs::File;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use nerofs_core::{Error, ErrorKind, Result};

/// A listening socket. Dropping it removes the file.
pub(crate) struct AdminSocket {
    path: PathBuf,
    /// Device and inode of the socket file, so that a file somebody else put there stays.
    identity: (u64, u64),
    /// Held as long as this server uses the path. The kernel releases it when the process dies.
    _lock: File,
}

fn failed(what: &str, path: &Path, e: io::Error) -> Error {
    Error::new(
        ErrorKind::Io,
        format!("[admin] socket: {what} {}: {e}", path.display()),
    )
    .with_source(e)
}

fn refused(message: String) -> Error {
    Error::new(
        ErrorKind::InvalidConfig,
        format!("[admin] socket: {message}"),
    )
}

impl AdminSocket {
    /// Creates the socket at `path` and starts listening.
    ///
    /// # Errors
    ///
    /// `InvalidConfig` if the directory belongs to another user or others may write to it, if
    /// another server uses the path, or if a file is there that is not a socket; `Io` for the rest.
    pub(crate) fn bind(path: &Path) -> Result<(Self, UnixListener)> {
        Self::bind_with(path, 0o600)
    }

    /// As [`Self::bind`], and the group of the file may connect too. In a directory with the set-group-id
    /// bit that is the group of the directory.
    ///
    /// # Errors
    ///
    /// As there.
    pub(crate) fn bind_for_group(path: &Path) -> Result<(Self, UnixListener)> {
        Self::bind_with(path, 0o660)
    }

    fn bind_with(path: &Path, mode: u32) -> Result<(Self, UnixListener)> {
        let dir = path
            .parent()
            .ok_or_else(|| refused(format!("{} has no directory", path.display())))?;
        check_dir(dir)?;
        let lock = lock_beside(path)?;
        // With the lock, a socket that is there was left behind by a server that died.
        match std::fs::symlink_metadata(path) {
            Ok(md) if md.file_type().is_socket() => {
                std::fs::remove_file(path).map_err(|e| failed("cannot replace", path, e))?;
            }
            Ok(_) => {
                return Err(refused(format!(
                    "{} exists and is not a socket; choose another path or remove it",
                    path.display()
                )));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(failed("cannot inspect", path, e)),
        }
        let listener = UnixListener::bind(path).map_err(|e| failed("cannot create", path, e))?;
        // The umask of the server keeps everybody else out until here.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| failed("cannot protect", path, e))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| failed("cannot prepare", path, e))?;
        let md = std::fs::symlink_metadata(path).map_err(|e| failed("cannot inspect", path, e))?;
        let socket = Self {
            path: path.to_owned(),
            identity: (md.dev(), md.ino()),
            _lock: lock,
        };
        Ok((socket, listener))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for AdminSocket {
    fn drop(&mut self) {
        // The lock file stays: removing it would let two servers lock two different files.
        let ours = std::fs::symlink_metadata(&self.path)
            .is_ok_and(|md| (md.dev(), md.ino()) == self.identity);
        if ours && let Err(e) = std::fs::remove_file(&self.path) {
            tracing::warn!(error = %e, "cannot remove the admin socket");
        }
    }
}

/// Whoever can write to the directory could put a socket of their own in place of ours.
fn check_dir(dir: &Path) -> Result<()> {
    let md = std::fs::symlink_metadata(dir).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            return refused(format!(
                "the directory {} does not exist; the packaged service creates /run/nerofs. Create \
                 it with mode 0700 for the user running the server, or remove [admin]",
                dir.display()
            ));
        }
        failed("cannot inspect", dir, e)
    })?;
    if !md.file_type().is_dir() {
        return Err(refused(format!(
            "{} must be a directory, not a symlink or file",
            dir.display()
        )));
    }
    if md.uid() != 0 && md.uid() != server_uid() {
        return Err(refused(format!(
            "{} belongs to uid {}; it must belong to root or to the user running the server",
            dir.display(),
            md.uid()
        )));
    }
    if md.mode() & 0o022 != 0 {
        return Err(refused(format!(
            "{} is writable by group or others (mode {:o}); use a directory of its own, or run \
             chmod go-w on it",
            dir.display(),
            md.mode() & 0o7777
        )));
    }
    Ok(())
}

fn lock_beside(path: &Path) -> Result<File> {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let lock_path = PathBuf::from(name);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(&lock_path)
        .map_err(|e| failed("cannot open", &lock_path, e))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(refused(format!(
            "{} is in use by another server process",
            path.display()
        ))),
        Err(std::fs::TryLockError::Error(e)) => Err(failed("cannot lock", &lock_path, e)),
    }
}

/// The user this server runs as.
pub(crate) fn server_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;

    use super::AdminSocket;

    /// A private directory and the socket path in it.
    fn place() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700)) // whatever the umask
            .tempdir()
            .unwrap();
        let path = dir.path().join("admin.sock");
        (dir, path)
    }

    fn refusal(path: &std::path::Path) -> String {
        AdminSocket::bind(path).err().unwrap().to_string()
    }

    #[test]
    fn it_is_private_replaces_a_left_over_one_and_goes_away() {
        let (_dir, path) = place();
        // A server that died leaves its socket behind.
        drop(UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        let (socket, _listener) = AdminSocket::bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        UnixStream::connect(&path).unwrap();
        drop(socket);
        assert!(!path.exists());
        AdminSocket::bind(&path).unwrap();
    }

    #[test]
    fn a_second_server_is_refused_and_does_not_disturb_the_first() {
        let (_dir, path) = place();
        let (_socket, _listener) = AdminSocket::bind(&path).unwrap();
        assert!(refusal(&path).contains("another server process"));
        UnixStream::connect(&path).unwrap();
    }

    #[test]
    fn a_file_that_is_not_ours_stays() {
        let (dir, path) = place();
        std::fs::write(&path, "x").unwrap();
        assert!(refusal(&path).contains("not a socket"));
        assert_eq!(std::fs::read(&path).unwrap(), b"x");

        // Not even a link to a socket is followed or removed.
        let other = dir.path().join("other.sock");
        let _live = UnixListener::bind(&other).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(refusal(&path).contains("not a socket"));
        assert!(path.is_symlink());

        // Something that took the place of our socket is not removed at the end.
        std::fs::remove_file(&path).unwrap();
        let (socket, _listener) = AdminSocket::bind(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, "y").unwrap();
        drop(socket);
        assert_eq!(std::fs::read(&path).unwrap(), b"y");
    }

    #[test]
    fn the_directory_must_be_ours_alone() {
        let (dir, path) = place();
        let set = |mode| {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        };
        for mode in [0o770, 0o707, 0o1777] {
            set(mode);
            assert!(refusal(&path).contains("writable by group or others"));
        }
        set(0o700);
        let link = dir.path().join("link");
        std::fs::create_dir(dir.path().join("real")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("real"), &link).unwrap();
        assert!(refusal(&link.join("admin.sock")).contains("not a symlink"));
        assert!(refusal(&dir.path().join("missing/admin.sock")).contains("does not exist"));
    }
}
