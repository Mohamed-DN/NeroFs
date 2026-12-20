// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Small secret-bearing files (the handle key file, the dataset identity): created atomically,
//! read back only when nobody else could have written them (MB-2a fix round 1, L-1 and L-2).
//!
//! Creating: the content goes to a temporary file in the same directory (mode 0600, `create_new`),
//! is synced, is linked to its final name (a link never replaces an existing file), and the
//! directory is synced. A crash leaves either no file or the complete file, never a short one.
//!
//! Reading: the directory must not be writable by group or others (anyone who can write there can
//! swap the file), the file is opened with `O_NOFOLLOW`, and it must be a regular file owned by the
//! effective user with no group or other permission bits.

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use nerofs_core::{Error, ErrorKind, Result};

/// Outcome of [`create_private_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Created {
    /// This call created the file.
    Yes,
    /// The file already existed (someone else created it, possibly just now); nothing was changed.
    AlreadyExisted,
}

fn io_error(what: &str, path: &Path, e: std::io::Error) -> Error {
    Error::new(ErrorKind::Io, format!("{what} {}", path.display())).with_source(e)
}

fn refused(message: String) -> Error {
    Error::new(ErrorKind::InvalidConfig, message)
}

fn sync_dir(dir: &Path) -> Result<()> {
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io_error("cannot sync directory", dir, e))
}

fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Creates `path` with `contents` and mode 0600, atomically and without replacing anything.
///
/// # Errors
///
/// `Io` for a failed create, write, sync or link.
pub fn create_private_file(path: &Path, contents: &[u8]) -> Result<Created> {
    let dir = parent_of(path);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| refused(format!("{}: not a usable file name", path.display())))?;
    let tmp: PathBuf = dir.join(format!(".{name}.tmp{}", std::process::id()));
    let mut file = match open_new(&tmp) {
        Ok(f) => f,
        // A leftover of an earlier crashed run with the same pid: ours to remove.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            std::fs::remove_file(&tmp).map_err(|e| io_error("cannot remove stale", &tmp, e))?;
            open_new(&tmp).map_err(|e| io_error("cannot create", &tmp, e))?
        }
        Err(e) => return Err(io_error("cannot create", &tmp, e)),
    };
    let written = file
        .write_all(contents)
        .and_then(|()| file.sync_all())
        .map_err(|e| io_error("cannot write", &tmp, e));
    drop(file);
    let outcome = match written {
        Ok(()) => match std::fs::hard_link(&tmp, path) {
            Ok(()) => Ok(Created::Yes),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(Created::AlreadyExisted),
            Err(e) => Err(io_error("cannot create", path, e)),
        },
        Err(e) => Err(e),
    };
    let _ = std::fs::remove_file(&tmp);
    if outcome? == Created::Yes {
        sync_dir(dir)?;
        return Ok(Created::Yes);
    }
    Ok(Created::AlreadyExisted)
}

/// Removes the temporary files `.{name}.tmp{pid}` that a writer of `path` left behind when it
/// crashed between creating the file and linking or removing it (R-MB2-29 N-3). A file of this
/// process is left alone; on Linux, `/proc/<pid>` is checked so live writers' temporary files are
/// kept (on non-Linux Unix without `/proc`, stale files are left in place rather than risk
/// deleting a live writer's file). Returns how many were removed. Failures are ignored: a leftover
/// is clutter, never a reason not to start.
pub fn remove_stale_temp_files(path: &Path) -> usize {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return 0;
    };
    let prefix = format!(".{name}.tmp");
    let Ok(entries) = std::fs::read_dir(parent_of(path)) else {
        return 0;
    };
    let own = std::process::id().to_string();
    let mut removed = 0;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        let Some(pid) = file_name.strip_prefix(&prefix) else {
            continue;
        };
        if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) || pid == own {
            continue;
        }
        #[cfg(target_os = "linux")]
        {
            if Path::new("/proc").join(pid).exists() {
                continue;
            }
            if std::fs::remove_file(entry.path()).is_ok() {
                removed += 1;
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = pid;
    }
    removed
}

fn open_new(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Checks that `dir` exists, is a real directory (not a symlink or file), is owned by the
/// effective user, and is not writable by group or others (`mode & 0o022 == 0`).
///
/// # Errors
///
/// `Io` if the directory cannot be inspected; `InvalidConfig` if it breaks a rule.
pub fn check_private_dir(dir: &Path) -> Result<()> {
    let euid = rustix::process::geteuid().as_raw();
    let dmd = std::fs::symlink_metadata(dir).map_err(|e| io_error("cannot inspect", dir, e))?;
    if !dmd.file_type().is_dir() {
        return Err(refused(format!(
            "{}: must be a directory, not a symlink or file",
            dir.display()
        )));
    }
    if dmd.uid() != euid {
        return Err(refused(format!(
            "{}: the directory is owned by uid {}, not by the user running the server (uid {euid})",
            dir.display(),
            dmd.uid()
        )));
    }
    if dmd.mode() & 0o022 != 0 {
        return Err(refused(format!(
            "{}: the directory is writable by group or others (mode {:o}); run chmod go-w on it",
            dir.display(),
            dmd.mode() & 0o7777
        )));
    }
    Ok(())
}

/// Reads at most `max_bytes` of the file at `path` as text, after the checks in the module
/// documentation.
///
/// # Errors
///
/// `InvalidConfig` when a rule is broken (the message names the path and the rule); `Io` for a
/// failed open or read.
pub fn read_private_file(path: &Path, max_bytes: u64) -> Result<String> {
    let euid = rustix::process::geteuid().as_raw();
    let dir = parent_of(path);
    let dmd = std::fs::metadata(dir).map_err(|e| io_error("cannot inspect", dir, e))?;
    if dmd.mode() & 0o022 != 0 {
        return Err(refused(format!(
            "{}: the directory is writable by group or others (mode {:o}); run chmod go-w on it",
            dir.display(),
            dmd.mode() & 0o7777
        )));
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
                refused(format!(
                    "{}: must be a regular file, not a symlink",
                    path.display()
                ))
            } else {
                io_error("cannot open", path, e)
            }
        })?;
    let md = file
        .metadata()
        .map_err(|e| io_error("cannot inspect", path, e))?;
    if !md.file_type().is_file() {
        return Err(refused(format!(
            "{}: must be a regular file, not a symlink or directory",
            path.display()
        )));
    }
    if md.uid() != euid {
        return Err(refused(format!(
            "{}: the file is owned by uid {}, not by the user running the server (uid {euid})",
            path.display(),
            md.uid()
        )));
    }
    if md.mode() & 0o077 != 0 {
        return Err(refused(format!(
            "{}: the file is accessible by group or others (mode {:o}); run chmod 600 on it",
            path.display(),
            md.mode() & 0o7777
        )));
    }
    let mut text = String::new();
    // One byte more than the limit shows a file that is too long to be the real thing.
    Read::by_ref(&mut file)
        .take(max_bytes.saturating_add(1))
        .read_to_string(&mut text)
        .map_err(|e| io_error("cannot read", path, e))?;
    if !u64::try_from(text.len()).is_ok_and(|n| n <= max_bytes) {
        return Err(refused(format!(
            "{}: the file is longer than {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(text)
}

/// A temporary directory with mode 0700 (the default depends on the umask, and a directory that
/// group or others can write is refused by [`read_private_file`]).
#[cfg(test)]
pub(crate) fn private_tempdir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::{Created, create_private_file, read_private_file};

    #[test]
    fn stale_temp_files_of_dead_writers_are_removed() {
        let dir = super::private_tempdir();
        let path = dir.path().join("secret");
        // A writer that crashed: a pid no process has. Others stay: a live pid, our own pid,
        // another name, a name without digits.
        let stale = dir.path().join(".secret.tmp4000000000");
        let live = dir
            .path()
            .join(format!(".secret.tmp{}", std::process::id()));
        let other = dir.path().join(".other.tmp4000000000");
        let odd = dir.path().join(".secret.tmpabc");
        for f in [&stale, &live, &other, &odd] {
            std::fs::write(f, b"x").unwrap();
        }
        assert_eq!(super::remove_stale_temp_files(&path), 1);
        assert!(!stale.exists());
        assert!(live.exists() && other.exists() && odd.exists());
    }

    #[test]
    fn create_is_atomic_private_and_never_replaces() {
        let dir = super::private_tempdir();
        let path = dir.path().join("secret");
        assert_eq!(create_private_file(&path, b"one\n").unwrap(), Created::Yes);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            create_private_file(&path, b"two\n").unwrap(),
            Created::AlreadyExisted
        );
        assert_eq!(read_private_file(&path, 64).unwrap(), "one\n");
        // No temporary file is left behind.
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
    }

    #[test]
    fn a_stale_temporary_file_does_not_block_creation() {
        let dir = super::private_tempdir();
        let tmp = dir
            .path()
            .join(format!(".secret.tmp{}", std::process::id()));
        std::fs::write(&tmp, "half").unwrap();
        let path = dir.path().join("secret");
        assert_eq!(create_private_file(&path, b"full\n").unwrap(), Created::Yes);
        assert_eq!(read_private_file(&path, 64).unwrap(), "full\n");
    }

    #[test]
    fn read_refuses_loose_directories_modes_symlinks_and_long_files() {
        let dir = super::private_tempdir();
        let path = dir.path().join("secret");
        create_private_file(&path, b"abc\n").unwrap();
        assert!(
            read_private_file(&path, 3)
                .unwrap_err()
                .message()
                .contains("longer than")
        );
        // Group- or world-readable file.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(
            read_private_file(&path, 64)
                .unwrap_err()
                .message()
                .contains("chmod 600")
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        // A symlink (the final component) is refused by O_NOFOLLOW itself.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(
            read_private_file(&link, 64)
                .unwrap_err()
                .message()
                .contains("not a symlink")
        );
        // A directory that others can write to.
        for mode in [0o770, 0o707, 0o777] {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            let e = read_private_file(&path, 64).unwrap_err();
            assert!(
                e.message().contains("chmod go-w"),
                "{mode:o}: {}",
                e.message()
            );
        }
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(read_private_file(&path, 64).unwrap(), "abc\n");
    }
}
