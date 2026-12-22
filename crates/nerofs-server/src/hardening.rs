// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Process settings that must hold before a dataset opens: private files, no core dumps, enough
//! file descriptors. They back up, and do not replace, the settings of the service manager.

use nerofs_core::config::Config;
use nerofs_vfs::data_native::MAX_DIRTY_FILES;

/// Descriptors set aside for everything that is not a client connection or an unsynced file:
/// concurrent VFS calls, the runtime, logs, and libraries.
const RESERVED_FILES: u64 = 192;
/// Descriptors of one open dataset besides its unsynced files.
const FILES_PER_DATASET: u64 = 16;
/// Fewest unsynced files a dataset may keep open; fewer would sync on nearly every write.
const MIN_DIRTY_FILES: usize = 16;

/// Applies the process settings. A setting the system refuses is logged and the server goes on:
/// none of them is the only protection.
#[cfg(target_os = "linux")]
pub fn harden_process() {
    use rustix::process::{DumpableBehavior, Resource, Rlimit};

    // Journal, metadata and lock files are for this user only, whatever umask we inherited.
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));

    // A core file or a debugger of the same user would show the handle keys and cached data.
    if let Err(e) = rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable) {
        tracing::warn!(error = %e, "cannot disable core dumps");
    }

    let limit = rustix::process::getrlimit(Resource::Nofile);
    if limit.current != limit.maximum {
        let raised = Rlimit {
            current: limit.maximum,
            maximum: limit.maximum,
        };
        if let Err(e) = rustix::process::setrlimit(Resource::Nofile, raised) {
            tracing::warn!(error = %e, "cannot raise the limit of open files");
        }
    }

    if rustix::process::geteuid().is_root() {
        tracing::warn!("running as root: use a dedicated user without privileges instead");
    }
}

/// Applies the process settings (none on this system).
#[cfg(not(target_os = "linux"))]
pub fn harden_process() {}

#[cfg(target_os = "linux")]
fn open_file_limit() -> Option<u64> {
    rustix::process::getrlimit(rustix::process::Resource::Nofile).current
}

#[cfg(not(target_os = "linux"))]
fn open_file_limit() -> Option<u64> {
    None
}

/// How many unsynced files each dataset may keep open so that all of them together, with every
/// allowed connection, stay below the process limit.
pub(crate) fn dirty_files_per_dataset(config: &Config) -> usize {
    let connections = config
        .listeners
        .iter()
        .map(|l| u64::from(l.max_connections))
        .fold(0, u64::saturating_add);
    let datasets = u64::try_from(config.datasets.len()).unwrap_or(u64::MAX);
    let (share, enough) = share_of(open_file_limit(), connections, datasets);
    if !enough {
        tracing::warn!(
            limit = open_file_limit(),
            connections,
            datasets,
            "the limit of open files is too low for this configuration: raise it (LimitNOFILE) or \
             lower max_connections, or a dataset can fail under load"
        );
    }
    share
}

/// The share of each dataset, and whether the limit really has room for it.
fn share_of(limit: Option<u64>, connections: u64, datasets: u64) -> (usize, bool) {
    let Some(limit) = limit else {
        return (MAX_DIRTY_FILES, true);
    };
    let fixed = RESERVED_FILES
        .saturating_add(connections)
        .saturating_add(datasets.saturating_mul(FILES_PER_DATASET));
    let each = limit.saturating_sub(fixed) / datasets.max(1);
    let each = usize::try_from(each).unwrap_or(usize::MAX);
    (
        each.clamp(MIN_DIRTY_FILES, MAX_DIRTY_FILES),
        each >= MIN_DIRTY_FILES,
    )
}

#[cfg(test)]
mod tests {
    use super::{MAX_DIRTY_FILES, MIN_DIRTY_FILES, share_of};

    #[test]
    fn datasets_share_what_the_open_file_limit_leaves() {
        assert_eq!(share_of(None, 256, 2), (MAX_DIRTY_FILES, true));
        assert_eq!(share_of(Some(524_288), 256, 2), (MAX_DIRTY_FILES, true));
        // The usual soft limit: two datasets must not keep 512 files each.
        assert_eq!(share_of(Some(1024), 256, 2), (272, true));
        assert_eq!(share_of(Some(256), 256, 1), (MIN_DIRTY_FILES, false));
        assert!(!share_of(Some(0), u64::MAX, u64::MAX).1);
        assert_eq!(share_of(Some(1024), 0, 0), (MAX_DIRTY_FILES, true));
    }
}
