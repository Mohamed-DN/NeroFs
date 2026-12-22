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

/// Where the bytes of a [`JournalDir::read_medium`] came from, weakest first. A report must state
/// it: only the last two say something about the medium (WP-2.5b §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReadSource {
    /// An ordinary read; the page cache may have answered it.
    PageCache,
    /// The range was dropped from the page cache first. This is advice: the kernel keeps dirty
    /// pages, and pages in use elsewhere. The drive's own cache is out of reach.
    CacheDropAdvised,
    /// The medium itself (the simulator).
    Medium,
}

/// Bytes read for verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediumRead {
    /// The bytes at the requested offset; shorter than asked only where the file ends.
    pub bytes: Vec<u8>,
    /// Size of the file at the time of the read.
    pub file_len: u64,
    /// How the read was served.
    pub source: ReadSource,
}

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

    /// Reads up to `len` bytes of `name` at `offset` for verification, past the page cache where
    /// the backend can. The default is an ordinary read of the whole file.
    ///
    /// # Errors
    ///
    /// [`nerofs_core::ErrorKind::NotFound`] when the name is missing,
    /// [`nerofs_core::ErrorKind::Io`] when the medium cannot be read; any other kind means that
    /// nothing was learned about the medium.
    fn read_medium(&self, name: &str, offset: u64, len: usize) -> Result<MediumRead> {
        let all = self.open(name)?.read_all()?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(all.len());
        let end = start.saturating_add(len).min(all.len());
        Ok(MediumRead {
            bytes: all.get(start..end).unwrap_or_default().to_vec(),
            file_len: u64::try_from(all.len()).unwrap_or(u64::MAX),
            source: ReadSource::PageCache,
        })
    }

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

    use super::{JournalDir, JournalFile, MediumRead, ReadSource, SyncHandle};

    /// `EIO`, the same number on every Unix.
    const EIO: i32 = 5;
    /// Cache drops are widened to this, the largest page size of the supported machines: the
    /// kernel keeps pages that a range covers only partly.
    #[cfg(target_os = "linux")]
    const DROP_ALIGN: u64 = 64 * 1024;
    #[cfg(target_os = "linux")]
    use nerofs_core::space::HostRoom;

    fn io(context: &str, path: &Path, e: std::io::Error) -> Error {
        Error::new(ErrorKind::Io, format!("{context} {}", path.display())).with_source(e)
    }

    /// An error of a verification read: only a missing name and `EIO` say something about the
    /// segment. The rest (`EMFILE`, a file that shrank during the read) does not.
    fn medium_error(context: &str, path: &Path, e: std::io::Error) -> Error {
        let kind = if e.kind() == std::io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else if e.raw_os_error() == Some(EIO) {
            ErrorKind::Io
        } else {
            ErrorKind::Unavailable
        };
        Error::new(kind, format!("{context} {}", path.display())).with_source(e)
    }

    /// Asks the kernel to drop `[offset, offset + len)` of `file` from the page cache.
    #[cfg(target_os = "linux")]
    fn drop_cached(file: &File, offset: u64, len: u64) -> ReadSource {
        let start = offset - offset % DROP_ALIGN;
        let end = offset
            .saturating_add(len)
            .checked_next_multiple_of(DROP_ALIGN)
            .unwrap_or(u64::MAX);
        let range = std::num::NonZeroU64::new(end - start);
        match rustix::fs::fadvise(file, start, range, rustix::fs::Advice::DontNeed) {
            Ok(()) => ReadSource::CacheDropAdvised,
            Err(_) => ReadSource::PageCache,
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn drop_cached(_file: &File, _offset: u64, _len: u64) -> ReadSource {
        ReadSource::PageCache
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

        /// Uses a read-only descriptor of its own. It never syncs, so it cannot consume a
        /// writeback error that a journal descriptor must see (R-1.8-5).
        fn read_medium(&self, name: &str, offset: u64, len: usize) -> Result<MediumRead> {
            let path = self.path(name)?;
            let file = File::open(&path).map_err(|e| medium_error("cannot open", &path, e))?;
            let file_len = file
                .metadata()
                .map_err(|e| medium_error("cannot stat", &path, e))?
                .len();
            let want = usize::try_from(file_len.saturating_sub(offset))
                .unwrap_or(usize::MAX)
                .min(len);
            let source = drop_cached(&file, offset, u64::try_from(want).unwrap_or(u64::MAX));
            let mut bytes = vec![0u8; want];
            file.read_exact_at(&mut bytes, offset)
                .map_err(|e| medium_error("cannot read", &path, e))?;
            Ok(MediumRead {
                bytes,
                file_len,
                source,
            })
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
        use super::super::{JournalDir, JournalFile, ReadSource};
        use super::FsDir;
        use nerofs_core::ErrorKind;

        #[test]
        fn read_medium_returns_ranges_and_classifies_errors() {
            let tmp = tempfile::tempdir().unwrap();
            let dir = FsDir::new(tmp.path()).unwrap();
            let body: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
            let mut f = dir.create_new("a").unwrap();
            f.write_at(0, &body).unwrap();
            f.sync_data().unwrap();
            let r = dir.read_medium("a", 70_000, 5000).unwrap();
            assert_eq!(r.bytes, body[70_000..75_000]);
            assert_eq!(r.file_len, 200_000);
            if cfg!(target_os = "linux") {
                assert_eq!(r.source, ReadSource::CacheDropAdvised);
            }
            let r = dir.read_medium("a", 199_990, 5000).unwrap();
            assert_eq!(r.bytes, body[199_990..]);
            assert!(dir.read_medium("a", 300_000, 1).unwrap().bytes.is_empty());
            let e = dir.read_medium("b", 0, 1).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::NotFound, "{e}");
        }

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
