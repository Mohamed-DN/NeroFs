// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The process settings. A file of its own: they change the whole test process.
#![cfg(target_os = "linux")]

use rustix::process::DumpableBehavior;

/// A core file or a debugger of the same user would show the keys.
#[test]
fn the_process_is_not_dumpable_and_its_files_are_private() {
    use std::os::unix::fs::PermissionsExt;

    nerofs_server::harden_process();
    assert_eq!(
        rustix::process::dumpable_behavior().unwrap(),
        DumpableBehavior::NotDumpable
    );
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("f");
    std::fs::write(&file, b"").unwrap();
    let mode = file.metadata().unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}
