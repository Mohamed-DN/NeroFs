// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Black-box tests of the `nerofs-server` command line (WP-1.0 acceptance criterion 2).

use std::io;
use std::process::{Command, Output};

fn run(args: &[&str]) -> io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_nerofs-server"))
        .args(args)
        .output()
}

#[test]
fn version_prints_package_version_and_succeeds() -> io::Result<()> {
    let out = run(&["--version"])?;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("nerofs-server {}", env!("CARGO_PKG_VERSION"))
    );
    Ok(())
}

#[test]
fn help_succeeds_and_prints_usage() -> io::Result<()> {
    let out = run(&["--help"])?;
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Usage: nerofs-server"));
    Ok(())
}

#[test]
fn no_arguments_refuses_to_start() -> io::Result<()> {
    let out = run(&[])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no service is implemented yet"));
    assert!(out.stdout.is_empty());
    Ok(())
}

#[test]
fn unknown_argument_is_a_usage_error() -> io::Result<()> {
    let out = run(&["--listen", "0.0.0.0:2049"])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown argument: --listen"));
    Ok(())
}
