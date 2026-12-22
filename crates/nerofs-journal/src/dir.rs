// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The journal's file seam (WP-1.2 ruling 1).
//!
//! The journal may depend only on core (`ARCHITECTURE.md` §6), so it owns this small interface.
//! [`FsDir`] is the production implementation (POSIX `pwrite`, `fdatasync`, directory `fsync`);
//! `SimDir` (feature `test-util`) is a deterministic in-memory model with crashes and faults.
//!
//! Durability contract the journal relies on:
//! - bytes written with [`JournalFile::write_at`] are durable only after a successful
//!   [`JournalFile::sync_data`] (or a [`SyncHandle`] of the same file), which also persists the
//!   file size;
//! - a created or removed name is durable only after [`JournalDir::sync_dir`].

use nerofs_core::Result;
use nerofs_core::space::HostRoom;

/// A directory holding one journal's segment files.
pub trait JournalDir: Send + Sync {
    /// File handle type.
    type File: JournalFile;

    /// Names of all entries (not only segments).
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn list(&self) -> Result<Vec<String>>;

    /// Creates a new empty file; fails if `name` exists.
    ///
    /// # Errors
    ///
    /// I/O errors, including an existing name.
    fn create_new(&self, name: &str) -> Result<Self::File>;

    /// Opens an existing file for reading and writing.
    ///
    /// # Errors
    ///
    /// I/O errors, including a missing name.
    fn open(&self, name: &str) -> Result<Self::File>;

    /// Removes a file.
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn remove(&self, name: &str) -> Result<()>;

    /// Makes previous creations and removals durable.
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn sync_dir(&self) -> Result<()>;

    /// Room on the host file system under the directory; `None` if there is no host.
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn host_room(&self) -> Result<Option<HostRoom>> {
        Ok(None)
    }
}

/// An open segment file.
pub trait JournalFile: Send {
    /// Current size in bytes.
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn len(&self) -> Result<u64>;

    /// Whether the file is empty.
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }

    /// Reads the whole file.
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn read_all(&self) -> Result<Vec<u8>>;

    /// Writes all of `data` at `offset`.
    ///
    /// # Errors
    ///
    /// I/O errors; after an error the bytes at that range are unknown.
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()>;

    /// Sets the file size.
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn truncate(&mut self, len: u64) -> Result<()>;

    /// Makes written bytes and the size durable (`fdatasync`).
    ///
    /// # Errors
    ///
    /// I/O errors; after an error the journal must assume unsynced data is lost (INV-2).
    fn sync_data(&mut self) -> Result<()>;

    /// A handle that can sync this file while the journal keeps appending (group commit).
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn sync_handle(&self) -> Result<Box<dyn SyncHandle>>;
}

/// Syncs one file from outside the journal lock.
pub trait SyncHandle: Send {
    /// As [`JournalFile::sync_data`].
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn sync_data(&self) -> Result<()>;
}

#[cfg(unix)]
pub use fs::FsDir;

#[cfg(unix)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "FsDir is the real POSIX filesystem seam for the journal (B-P2-04)"
)]
mod fs {
    use std::fs::{File, OpenOptions};
    use std::os::unix::fs::FileExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use nerofs_core::{Error, ErrorKind, Result};

    use super::{JournalDir, JournalFile, SyncHandle};
    #[cfg(target_os = "linux")]
    use nerofs_core::space::HostRoom;

    fn io(context: &str, path: &Path, e: std::io::Error) -> Error {
        Error::new(ErrorKind::Io, format!("{context} {}", path.display())).with_source(e)
    }

    // R-1.8-5: a sync is issued once and its error is final. std's `File::sync_data` and
    // `sync_all` retry on `EINTR`, and a retried fsync can return success for data whose
    // writeback error the first call consumed.
    #[cfg(target_os = "linux")]
    fn sync_data_once(file: &File) -> std::io::Result<()> {
        rustix::fs::fdatasync(file).map_err(std::io::Error::from)
    }

    #[cfg(not(target_os = "linux"))]
    fn sync_data_once(file: &File) -> std::io::Result<()> {
        file.sync_data()
    }

    #[cfg(target_os = "linux")]
    fn sync_all_once(file: &File) -> std::io::Result<()> {
        rustix::fs::fsync(file).map_err(std::io::Error::from)
    }

    #[cfg(not(target_os = "linux"))]
    fn sync_all_once(file: &File) -> std::io::Result<()> {
        file.sync_all()
    }

    /// A journal directory on a POSIX filesystem.
    #[derive(Debug, Clone)]
    pub struct FsDir {
        root: PathBuf,
    }

    impl FsDir {
        /// Uses an existing directory.
        ///
        /// # Errors
        ///
        /// [`ErrorKind::NotFound`] when `root` is not a directory.
        pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
            let root = root.into();
            if !root.is_dir() {
                return Err(Error::new(
                    ErrorKind::NotFound,
                    format!("journal directory {} does not exist", root.display()),
                ));
            }
            Ok(Self { root })
        }

        /// Creates the journal directory if needed (its parent must exist) and makes its name
        /// durable by fsyncing the parent. The parent is fsynced every time, also when the
        /// directory already exists: an earlier attempt may have been killed between creating it
        /// and the fsync (G2 re-review finding N1).
        ///
        /// # Errors
        ///
        /// I/O errors, including a missing parent.
        pub fn create(root: impl Into<PathBuf>) -> Result<Self> {
            let root = root.into();
            if !root.is_dir() {
                std::fs::create_dir(&root).map_err(|e| io("cannot create", &root, e))?;
            }
            let parent = root
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            File::open(parent)
                .and_then(|d| sync_all_once(&d))
                .map_err(|e| io("cannot sync directory", parent, e))?;
            Ok(Self { root })
        }

        /// Opens `path` twice: once for reads and writes, once for group-commit fsyncs. They are
        /// separate open file descriptions, so a writeback error is reported to both (errseq,
        /// G2 finding F2), and the second one is opened once per segment, not once per batch
        /// (re-review finding N3).
        fn open_pair(path: PathBuf, create: bool) -> Result<FsFile> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(create)
                .open(&path)
                .map_err(|e| {
                    io(
                        if create {
                            "cannot create"
                        } else {
                            "cannot open"
                        },
                        &path,
                        e,
                    )
                })?;
            let sync_file = OpenOptions::new()
                .read(true)
                .open(&path)
                .map_err(|e| io("cannot open a sync handle for", &path, e))?;
            Ok(FsFile {
                file,
                sync_file: Arc::new(sync_file),
                path,
            })
        }

        fn path(&self, name: &str) -> Result<PathBuf> {
            if name.is_empty() || name.contains('/') || name == "." || name == ".." {
                return Err(Error::new(
                    ErrorKind::InvalidArgument,
                    format!("invalid journal file name {name:?}"),
                ));
            }
            Ok(self.root.join(name))
        }
    }

    impl JournalDir for FsDir {
        type File = FsFile;

        fn list(&self) -> Result<Vec<String>> {
            let mut names = Vec::new();
            let entries =
                std::fs::read_dir(&self.root).map_err(|e| io("cannot list", &self.root, e))?;
            for entry in entries {
                let entry = entry.map_err(|e| io("cannot list", &self.root, e))?;
                // Names that are not UTF-8 cannot be segments; they are reported as ignored.
                names.push(entry.file_name().to_string_lossy().into_owned());
            }
            Ok(names)
        }

        fn create_new(&self, name: &str) -> Result<FsFile> {
            Self::open_pair(self.path(name)?, true)
        }

        fn open(&self, name: &str) -> Result<FsFile> {
            Self::open_pair(self.path(name)?, false)
        }

        fn remove(&self, name: &str) -> Result<()> {
            let path = self.path(name)?;
            std::fs::remove_file(&path).map_err(|e| io("cannot remove", &path, e))
        }

        fn sync_dir(&self) -> Result<()> {
            File::open(&self.root)
                .and_then(|d| sync_all_once(&d))
                .map_err(|e| io("cannot sync directory", &self.root, e))
        }

        #[cfg(target_os = "linux")]
        fn host_room(&self) -> Result<Option<HostRoom>> {
            use std::os::unix::fs::MetadataExt;
            let meta =
                std::fs::metadata(&self.root).map_err(|e| io("cannot stat", &self.root, e))?;
            let st = rustix::fs::statvfs(&self.root)
                .map_err(|e| io("cannot statvfs", &self.root, e.into()))?;
            Ok(Some(HostRoom {
                total_bytes: st.f_blocks.saturating_mul(st.f_frsize),
                avail_bytes: st.f_bavail.saturating_mul(st.f_frsize),
                block_bytes: st.f_frsize,
                total_files: if st.f_files == 0 {
                    u64::MAX
                } else {
                    st.f_files
                },
                avail_files: if st.f_files == 0 {
                    u64::MAX
                } else {
                    st.f_favail
                },
                device: meta.dev(),
            }))
        }
    }

    /// A segment file on a POSIX filesystem.
    #[derive(Debug)]
    pub struct FsFile {
        file: File,
        sync_file: Arc<File>,
        path: PathBuf,
    }

    impl JournalFile for FsFile {
        fn len(&self) -> Result<u64> {
            self.file
                .metadata()
                .map(|m| m.len())
                .map_err(|e| io("cannot stat", &self.path, e))
        }

        fn read_all(&self) -> Result<Vec<u8>> {
            let len = usize::try_from(self.len()?).map_err(|_| {
                Error::new(
                    ErrorKind::Corrupt,
                    format!("{} is too large", self.path.display()),
                )
            })?;
            let mut buf = vec![0u8; len];
            self.file
                .read_exact_at(&mut buf, 0)
                .map_err(|e| io("cannot read", &self.path, e))?;
            Ok(buf)
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
            self.file
                .write_all_at(data, offset)
                .map_err(|e| io("cannot write", &self.path, e))
        }

        fn truncate(&mut self, len: u64) -> Result<()> {
            self.file
                .set_len(len)
                .map_err(|e| io("cannot truncate", &self.path, e))
        }

        fn sync_data(&mut self) -> Result<()> {
            sync_data_once(&self.file).map_err(|e| io("cannot fsync", &self.path, e))
        }

        fn sync_handle(&self) -> Result<Box<dyn SyncHandle>> {
            // The second open file description made in `open_pair` (F2, N3).
            Ok(Box::new(FsSync {
                file: Arc::clone(&self.sync_file),
                path: self.path.clone(),
            }))
        }
    }

    struct FsSync {
        file: Arc<File>,
        path: PathBuf,
    }

    impl SyncHandle for FsSync {
        fn sync_data(&self) -> Result<()> {
            sync_data_once(&self.file).map_err(|e| io("cannot fsync", &self.path, e))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::super::{JournalDir, JournalFile};
        use super::FsDir;

        #[test]
        fn create_write_read_truncate_remove() {
            let tmp = tempfile::tempdir().unwrap();
            let dir = FsDir::new(tmp.path()).unwrap();
            let mut f = dir.create_new("a").unwrap();
            assert!(dir.create_new("a").is_err());
            f.write_at(0, b"hello").unwrap();
            f.write_at(10, b"x").unwrap();
            assert_eq!(f.len().unwrap(), 11);
            f.sync_data().unwrap();
            f.sync_handle().unwrap().sync_data().unwrap();
            dir.sync_dir().unwrap();
            let g = dir.open("a").unwrap();
            assert_eq!(g.read_all().unwrap(), b"hello\0\0\0\0\0x");
            f.truncate(5).unwrap();
            assert_eq!(dir.open("a").unwrap().read_all().unwrap(), b"hello");
            assert_eq!(dir.list().unwrap(), vec!["a".to_owned()]);
            dir.remove("a").unwrap();
            assert!(dir.open("a").is_err());
            assert!(dir.create_new("../escape").is_err());
            assert!(FsDir::new(tmp.path().join("missing")).is_err());
            let created = FsDir::create(tmp.path().join("journal")).unwrap();
            assert!(created.list().unwrap().is_empty());
            assert!(
                FsDir::create(tmp.path().join("journal")).is_ok(),
                "existing is fine"
            );
            assert!(FsDir::create(tmp.path().join("no/parent")).is_err());
        }
    }
}
