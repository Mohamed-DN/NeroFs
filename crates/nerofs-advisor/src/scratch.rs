// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The safety rules for everything the advisor writes (PERF-ADVISOR §5):
//!
//! - benchmarks and the workload write only inside a [`ScratchDir`];
//! - the directory that the operator names must be empty, must not be a symbolic link and must not
//!   be in a NeroFS dataset, however deep; anything else is refused before a byte is written;
//! - nothing is written into that directory itself: the advisor makes a directory of its own in it,
//!   with a random name and mode 0700;
//! - every write is first reserved against the store's byte budget ([`Budget`]);
//! - the files that the advisor made are removed when the run ends, also when it fails (`Drop`).
//!   Each one is known by name and inode. What anybody else put there stays, and is reported.

use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use nerofs_core::rand::{OsRng, Rng};
use nerofs_core::{Error, ErrorKind, Result};
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

/// Files that mark a directory of a NeroFS dataset, as the server and its crates name them:
/// the metadata directory, the data directory, and the stores of an encrypted dataset's keys.
/// The advisor links the core only, so the names are repeated here.
const DATASET_FILES: &[&str] = &[
    "metadata.redb",
    "dataset-id",
    "data-dir-marked",
    "nfs-handle-keys",
    ".nerofs-dataset",
    "keystore.nfks",
    "weks.sealed",
];
/// Suffix of journal segments; a file with it marks a journal directory.
const JOURNAL_SUFFIX: &str = ".nerojrnl";

/// A byte allowance shared by every writer on one store.
#[derive(Debug)]
pub struct Budget {
    cap: u64,
    used: AtomicU64,
}

impl Budget {
    /// A budget of `cap` bytes.
    #[must_use]
    pub fn new(cap: u64) -> Self {
        Self {
            cap,
            used: AtomicU64::new(0),
        }
    }

    /// Reserves `bytes`; `false` (and nothing reserved) when that would pass the cap.
    pub fn try_reserve(&self, bytes: u64) -> bool {
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|total| *total <= self.cap)
            })
            .is_ok()
    }

    /// Bytes reserved so far.
    #[must_use]
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }

    /// Bytes still available.
    #[must_use]
    pub fn remaining(&self) -> u64 {
        self.cap.saturating_sub(self.used())
    }

    /// The cap.
    #[must_use]
    pub fn cap(&self) -> u64 {
        self.cap
    }
}

/// Which file or directory something is, whatever its name: device and inode.
type FileId = (u64, u64);

/// A file in the advisor's directory that cleanup may remove.
#[derive(Debug)]
struct Made {
    name: String,
    /// Kept open, so that no other file can get its inode number. `None` for a file that an
    /// external tool makes: only its name is known.
    file: Option<File>,
}

/// A directory the advisor made, held open together with the directory it is in.
#[derive(Debug)]
struct MadeDir {
    parent: OwnedFd,
    name: PathBuf,
    id: FileId,
}

impl MadeDir {
    /// Makes `name` in `parent`, which must not exist, and opens it.
    fn create(parent: OwnedFd, name: PathBuf) -> Result<(Self, OwnedFd)> {
        rustix::fs::mkdirat(&parent, &name, Mode::RWXU).map_err(std::io::Error::from)?;
        let dir = rustix::fs::openat(&parent, &name, DIR_FLAGS, Mode::empty())
            .map_err(std::io::Error::from)?;
        let stat = rustix::fs::fstat(&dir).map_err(std::io::Error::from)?;
        let id = (stat.st_dev, stat.st_ino);
        Ok((Self { parent, name, id }, dir))
    }

    /// Removes the directory if it is still the same one and empty.
    fn remove(&self) -> Result<()> {
        match rustix::fs::statat(&self.parent, &self.name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if (stat.st_dev, stat.st_ino) == self.id => {}
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => return Err(std::io::Error::from(e).into()),
            Ok(_) => return Err(left("a directory was replaced by something else")),
        }
        // Never recursive: this fails while anything is in it.
        match rustix::fs::unlinkat(&self.parent, &self.name, AtFlags::REMOVEDIR) {
            Ok(()) => Ok(()),
            Err(Errno::NOTEMPTY | Errno::EXIST) => {
                Err(left("a directory holds something the advisor did not make"))
            }
            Err(e) => Err(std::io::Error::from(e).into()),
        }
    }
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The error for something that cleanup does not touch.
fn left(what: &str) -> Error {
    Error::new(ErrorKind::Io, format!("{what}; it was left in place"))
}

/// A directory of the advisor's own inside a checked scratch directory, with its byte budget.
#[derive(Debug)]
pub struct ScratchDir {
    name: String,
    /// The advisor's own directory.
    path: PathBuf,
    dir: OwnedFd,
    own: MadeDir,
    /// The directory the operator named, when the advisor had to make it.
    outer: Option<MadeDir>,
    made: Mutex<Vec<Made>>,
    budget: Budget,
    cleaned: bool,
}

/// What marks `dir` as part of a NeroFS dataset, if anything does.
///
/// A directory that may be passed through but not listed (such as `/home` on many machines) is
/// asked for the known names only. A dataset's own directories are 0700, so whoever gets below one
/// can also list it.
fn dataset_marker(dir: &Path) -> Result<Option<String>> {
    for name in DATASET_FILES {
        match std::fs::symlink_metadata(dir.join(name)) {
            Ok(_) => return Ok(Some((*name).to_owned())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::from(e)),
        }
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Ok(None),
        Err(e) => return Err(Error::from(e)),
    };
    let mut shard = None;
    for entry in entries {
        let name = entry?.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.ends_with(JOURNAL_SUFFIX) {
            return Ok(Some(name.to_owned()));
        }
        if is_shard(name) {
            shard.get_or_insert_with(|| name.to_owned());
        }
    }
    // The data directory of a server from before `.nerofs-dataset`: files are `ef/cd/<inode id>`.
    Ok(shard.filter(|name| {
        std::fs::read_dir(dir.join(name)).is_ok_and(|entries| {
            entries
                .filter_map(std::result::Result::ok)
                .any(|e| e.file_name().to_str().is_some_and(is_shard))
        })
    }))
}

/// Whether `name` is a directory name of the native data plane.
fn is_shard(name: &str) -> bool {
    name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

impl ScratchDir {
    /// Checks `path` and makes a directory of the advisor's own in it, for store `name`.
    ///
    /// A missing `path` is created (its parent must exist) and removed again at cleanup; an
    /// existing one must be empty and is left in place.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for a bad name, a symbolic link, a non-directory, a
    /// directory that is not empty, or one that is or sits inside a NeroFS dataset, at any depth;
    /// [`ErrorKind::Io`] when it cannot be inspected or created.
    pub fn prepare(name: &str, path: &Path, max_bytes: u64) -> Result<Self> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "a store name may only contain letters, digits, '-' and '_'",
            ));
        }
        let refuse = |why: &str| {
            Error::new(
                ErrorKind::InvalidArgument,
                format!("scratch directory for store {name} refused: {why}"),
            )
        };
        let cannot_create = |e: std::io::Error| {
            Error::new(
                ErrorKind::Io,
                format!(
                    "cannot create the scratch directory of store {name} (its parent must exist)"
                ),
            )
            .with_source(e)
        };
        let absolute = std::path::absolute(path)?;
        let exists = match std::fs::symlink_metadata(&absolute) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(refuse("it is a symbolic link"));
            }
            Ok(meta) if !meta.is_dir() => return Err(refuse("it is not a directory")),
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(Error::from(e)),
        };
        // The real path: a link further up must not hide a dataset.
        let path = if exists {
            absolute.canonicalize()?
        } else {
            let (Some(parent), Some(last)) = (absolute.parent(), absolute.file_name()) else {
                return Err(refuse("its path has no last component"));
            };
            parent.canonicalize().map_err(cannot_create)?.join(last)
        };
        if exists {
            if let Some(marker) = dataset_marker(&path)? {
                return Err(refuse(&format!("it contains a NeroFS dataset ({marker})")));
            }
            // This also refuses one that has a dataset further down.
            if std::fs::read_dir(&path)?.next().is_some() {
                return Err(refuse("it is not empty"));
            }
        }
        for parent in path.ancestors().skip(1) {
            if let Some(marker) = dataset_marker(parent)? {
                return Err(refuse(&format!(
                    "a parent directory holds a NeroFS dataset ({marker})"
                )));
            }
        }

        let open = |dir: &Path| {
            rustix::fs::open(dir, DIR_FLAGS, Mode::empty()).map_err(std::io::Error::from)
        };
        let (outer, dir) = if exists {
            (None, open(&path)?)
        } else {
            let (Some(parent), Some(last)) = (path.parent(), path.file_name()) else {
                return Err(refuse("its path has no last component"));
            };
            let (outer, dir) = MadeDir::create(open(parent)?, last.into())
                .map_err(|e| cannot_create(std::io::Error::other(e)))?;
            (Some(outer), dir)
        };
        let own = random_name().and_then(|n| MadeDir::create(dir, n));
        let (own, dir) = match own {
            Ok(own) => own,
            Err(e) => {
                if let Some(outer) = outer {
                    // Best effort: the error that is returned says more.
                    let _ = outer.remove();
                }
                return Err(e);
            }
        };
        Ok(Self {
            name: name.to_owned(),
            path: path.join(&own.name),
            dir,
            own,
            outer,
            made: Mutex::new(Vec::new()),
            budget: Budget::new(max_bytes),
            cleaned: false,
        })
    }

    /// The store role this directory belongs to.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The advisor's own directory, inside the one that the operator named.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The byte budget of this store.
    #[must_use]
    pub fn budget(&self) -> &Budget {
        &self.budget
    }

    fn note(&self, name: &str, file: Option<File>) {
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        made.push(Made {
            name: name.to_owned(),
            file,
        });
    }

    /// Makes the new file `name` for writing; cleanup removes it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`] when it cannot be made, also when something has that name already.
    pub fn create_file(&self, name: &str) -> Result<File> {
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        let mode = Mode::RUSR | Mode::WUSR;
        let file = File::from(
            rustix::fs::openat(&self.dir, name, flags, mode).map_err(std::io::Error::from)?,
        );
        // Noted before anything can fail: from here on the file is there.
        let kept = file.try_clone();
        let failed = kept.as_ref().err().map(std::io::Error::kind);
        self.note(name, kept.ok());
        failed.map_or(Ok(file), |kind| Err(std::io::Error::from(kind).into()))
    }

    /// Opens the file `name`, made with [`ScratchDir::create_file`], for reading and writing.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`] when it cannot be opened, also when it is a symbolic link.
    pub fn open_file(&self, name: &str) -> Result<File> {
        let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file = rustix::fs::openat(&self.dir, name, flags, Mode::empty());
        Ok(File::from(file.map_err(std::io::Error::from)?))
    }

    /// Says that an external tool is about to make the file `name`; cleanup removes it if it is
    /// there.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`] when something has that name already.
    pub fn expect_file(&self, name: &str) -> Result<()> {
        match rustix::fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => {
                self.note(name, None);
                Ok(())
            }
            Ok(_) => Err(std::io::Error::from(Errno::EXIST).into()),
            Err(e) => Err(std::io::Error::from(e).into()),
        }
    }

    /// Removes the file `name`, made with [`ScratchDir::create_file`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`] when it cannot be removed or is not the file that was made.
    pub fn remove_file(&self, name: &str) -> Result<()> {
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(index) = made.iter().position(|m| m.name == name) else {
            return Err(left("the advisor did not make this file"));
        };
        let entry = made.swap_remove(index);
        drop(made);
        self.remove(&entry)
    }

    /// Removes one entry, if it is what the advisor made. Never follows a link, never recursive.
    fn remove(&self, made: &Made) -> Result<()> {
        let name = made.name.as_str();
        let stat = match rustix::fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => return Err(std::io::Error::from(e).into()),
        };
        let ours = match &made.file {
            Some(file) => {
                let meta = file.metadata()?;
                (stat.st_dev, stat.st_ino) == (meta.dev(), meta.ino())
            }
            None => FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile,
        };
        if !ours {
            return Err(left("a file was replaced by something else"));
        }
        rustix::fs::unlinkat(&self.dir, name, AtFlags::empty())
            .map_err(|e| std::io::Error::from(e).into())
    }

    /// Removes the files the advisor made, its own directory, and the directory around it when the
    /// advisor made that too. Nothing else is ever removed: a directory that holds something else
    /// stays, and that is an error.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`] for the first entry that cannot be removed; cleanup continues past it.
    pub fn cleanup(&mut self) -> Result<()> {
        if self.cleaned {
            return Ok(());
        }
        self.cleaned = true;
        let made = std::mem::take(self.made.get_mut().unwrap_or_else(PoisonError::into_inner));
        let mut results: Vec<Result<()>> = made.iter().map(|m| self.remove(m)).collect();
        results.push(self.own.remove());
        results.extend(self.outer.as_ref().map(MadeDir::remove));
        results.into_iter().collect()
    }
}

/// A directory name that nothing else has.
fn random_name() -> Result<PathBuf> {
    let (a, b) = (OsRng.next_u64()?, OsRng.next_u64()?);
    Ok(format!("nerofs-advisor-{a:016x}{b:016x}").into())
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        // Best effort on an early exit; the normal path calls cleanup() and reports its error.
        let _ = self.cleanup();
    }
}
