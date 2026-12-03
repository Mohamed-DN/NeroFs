// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Where `/proc` and `/sys` live. Production uses the real roots; tests point them at the
//! committed fixture trees so every probe runs against real captured files.

use std::path::{Path, PathBuf};

/// The two kernel file systems the probes read, with std only.
#[derive(Debug, Clone)]
pub struct Roots {
    /// The `/proc` directory.
    pub proc: PathBuf,
    /// The `/sys` directory.
    pub sys: PathBuf,
}

impl Roots {
    /// The real `/proc` and `/sys`.
    #[must_use]
    pub fn system() -> Self {
        Self {
            proc: PathBuf::from("/proc"),
            sys: PathBuf::from("/sys"),
        }
    }

    /// A tree with `proc/` and `sys/` below `base` (the fixture layout).
    #[must_use]
    pub fn under(base: &Path) -> Self {
        Self {
            proc: base.join("proc"),
            sys: base.join("sys"),
        }
    }

    /// `relative` below the proc root.
    #[must_use]
    pub fn proc_path(&self, relative: &str) -> PathBuf {
        self.proc.join(relative)
    }

    /// `relative` below the sys root.
    #[must_use]
    pub fn sys_path(&self, relative: &str) -> PathBuf {
        self.sys.join(relative)
    }

    /// The text of a proc file, or `None` when it is missing or unreadable.
    #[must_use]
    pub fn read_proc(&self, relative: &str) -> Option<String> {
        std::fs::read_to_string(self.proc_path(relative)).ok()
    }

    /// The trimmed text of a sys file, or `None` when it is missing or unreadable.
    #[must_use]
    pub fn read_sys(&self, relative: &str) -> Option<String> {
        read_trimmed(&self.sys_path(relative))
    }
}

/// The trimmed text of a file, or `None` when it is missing, unreadable or not UTF-8.
#[must_use]
pub fn read_trimmed(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
}
