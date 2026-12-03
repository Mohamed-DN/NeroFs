// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The safety rules for everything the advisor writes (PERF-ADVISOR §5):
//!
//! - benchmarks and the workload write only inside a [`ScratchDir`];
//! - a scratch directory must be empty, must not be a symbolic link and must not be (or sit in) a
//!   NeroFS dataset; anything else is refused before a byte is written;
//! - every write is first reserved against the store's byte budget ([`Budget`]);
//! - what was written is removed when the run ends, also when it fails (`Drop`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use nerofs_core::{Error, ErrorKind, Result};

/// File name of the metadata engine's database; its presence marks a NeroFS dataset.
const METADATA_FILE: &str = "metadata.redb";
/// Suffix of journal segments; a file with it marks a NeroFS dataset.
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

/// A checked, empty directory the advisor may write to, with its byte budget.
#[derive(Debug)]
pub struct ScratchDir {
    name: String,
    path: PathBuf,
    created: bool,
    budget: Budget,
    cleaned: bool,
}

fn contains_dataset_marker(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.filter_map(std::result::Result::ok).any(|e| {
        e.file_name()
            .to_str()
            .is_some_and(|n| n == METADATA_FILE || n.ends_with(JOURNAL_SUFFIX))
    })
}

impl ScratchDir {
    /// Checks `path` and prepares it as the scratch directory of store `name`.
    ///
    /// A missing directory is created (its parent must exist) and removed again at cleanup; an
    /// existing one must be empty and is left in place.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for a bad name, a symbolic link, a non-directory, a
    /// directory that is not empty, or one that is or sits inside a NeroFS dataset;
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
        // A relative path has no usable parent: make it absolute before the dataset checks.
        let absolute = std::path::absolute(path)?;
        let path = absolute.as_path();
        let refuse = |why: &str| {
            Error::new(
                ErrorKind::InvalidArgument,
                format!("scratch directory for store {name} refused: {why}"),
            )
        };
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
            && contains_dataset_marker(parent)
        {
            return Err(refuse("its parent directory holds a NeroFS dataset"));
        }
        let created = match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(refuse("it is a symbolic link"));
                }
                if !meta.is_dir() {
                    return Err(refuse("it is not a directory"));
                }
                if contains_dataset_marker(path) {
                    return Err(refuse("it contains a NeroFS dataset"));
                }
                let mut entries = std::fs::read_dir(path)?;
                if entries.next().is_some() {
                    return Err(refuse("it is not empty"));
                }
                false
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(path).map_err(|e| {
                    Error::new(
                        ErrorKind::Io,
                        format!("cannot create the scratch directory of store {name} (its parent must exist)"),
                    )
                    .with_source(e)
                })?;
                true
            }
            Err(e) => return Err(Error::from(e)),
        };
        Ok(Self {
            name: name.to_owned(),
            path: path.to_owned(),
            created,
            budget: Budget::new(max_bytes),
            cleaned: false,
        })
    }

    /// The store role this directory belongs to.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The byte budget of this store.
    #[must_use]
    pub fn budget(&self) -> &Budget {
        &self.budget
    }

    /// Removes everything the advisor wrote (and the directory itself when it created it).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Io`] for the first entry that cannot be removed; cleanup continues past it.
    pub fn cleanup(&mut self) -> Result<()> {
        if self.cleaned {
            return Ok(());
        }
        self.cleaned = true;
        let mut first_error = None;
        if let Ok(entries) = std::fs::read_dir(&self.path) {
            for entry in entries.filter_map(std::result::Result::ok) {
                let p = entry.path();
                // symlink_metadata: never follow a link out of the scratch directory.
                let result = match std::fs::symlink_metadata(&p) {
                    Ok(m) if m.is_dir() => std::fs::remove_dir_all(&p),
                    Ok(_) => std::fs::remove_file(&p),
                    Err(e) => Err(e),
                };
                if let Err(e) = result {
                    first_error.get_or_insert(e);
                }
            }
        }
        if self.created
            && let Err(e) = std::fs::remove_dir(&self.path)
        {
            first_error.get_or_insert(e);
        }
        first_error.map_or(Ok(()), |e| Err(Error::from(e)))
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        // Best effort on an early exit; the normal path calls cleanup() and reports its error.
        let _ = self.cleanup();
    }
}
