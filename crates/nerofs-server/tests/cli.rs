// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Black-box tests of the `nerofs-server` command line (WP-1.0 criterion 2, WP-1.1 criterion 6).

use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Output};

use tempfile::NamedTempFile;

fn run(args: &[&str]) -> io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_nerofs-server"))
        .args(args)
        .output()
}

fn run_with_file(args: &[&str], contents: &str) -> io::Result<Output> {
    let mut file = NamedTempFile::new()?;
    file.write_all(contents.as_bytes())?;
    let path = file
        .path()
        .to_str()
        .ok_or_else(|| io::Error::other("temp path"))?;
    let mut full: Vec<&str> = args.to_vec();
    full.push(path);
    run(&full)
}

fn example_config() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../config/nerofs.example.toml")
        .to_string_lossy()
        .into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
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
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Usage: nerofs-server"));
    assert!(text.contains("check --config"));
    Ok(())
}

#[test]
fn no_arguments_is_a_usage_error() -> io::Result<()> {
    let out = run(&[])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("no command given"));
    assert!(out.stdout.is_empty());
    Ok(())
}

#[test]
fn unknown_argument_is_a_usage_error() -> io::Result<()> {
    let out = run(&["--listen", "0.0.0.0:2049"])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("unknown argument: --listen"));
    Ok(())
}

#[test]
fn check_accepts_the_example_config() -> io::Result<()> {
    let out = run(&["check", "--config", &example_config()])?;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains("configuration is valid"));
    Ok(())
}

#[test]
fn check_reports_unknown_keys_with_their_line() -> io::Result<()> {
    let out = run_with_file(
        &["check", "--config"],
        "config_version = 1\n[log]\nlevel = \"info\"\nformt = \"json\"\n",
    )?;
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("line 4"), "{err}");
    assert!(err.contains("formt"), "{err}");
    assert!(out.stdout.is_empty());
    Ok(())
}

#[test]
fn check_refuses_a_newer_config_version() -> io::Result<()> {
    let out = run_with_file(&["check", "--config"], "config_version = 3\n")?;
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("newer"), "{}", stderr(&out));
    Ok(())
}

#[test]
fn check_reports_a_missing_file() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("absent.toml");
    let out = run(&["check", "--config", &missing.to_string_lossy()])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("cannot open"), "{}", stderr(&out));
    Ok(())
}

#[test]
fn bare_config_flag_does_not_start_a_service() -> io::Result<()> {
    let out = run(&["--config", &example_config()])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("serve --config"), "{}", stderr(&out));
    assert!(out.stdout.is_empty());
    Ok(())
}

#[test]
fn serve_without_config_is_a_usage_error() -> io::Result<()> {
    let out = run(&["serve"])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("serve requires --config"));
    Ok(())
}

#[test]
fn serve_with_an_invalid_config_fails_before_logging() -> io::Result<()> {
    let out = run_with_file(&["serve", "--config"], "config_version = 1\nbogus = 1\n")?;
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("bogus"), "{err}");
    assert!(!err.contains("starting"), "{err}");
    Ok(())
}

#[test]
fn check_accepts_a_schema_one_file() -> io::Result<()> {
    let out = run_with_file(
        &["check", "--config"],
        "config_version = 1\n[log]\nlevel = \"warn\"\n",
    )?;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    Ok(())
}

const ZONE: &str = "[[zone]]\nname = \"lan\"\ntrusted = true\ncidrs = [\"192.168.1.0/24\"]\n";

#[test]
fn check_accepts_zones_and_a_listener() -> io::Result<()> {
    let text = format!(
        "config_version = 2\n{ZONE}[[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"192.168.1.10\"\nport = 2049\nzones = [\"lan\"]\n"
    );
    let out = run_with_file(&["check", "--config"], &text)?;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    Ok(())
}

#[test]
fn check_refuses_a_listener_without_zones() -> io::Result<()> {
    let text = format!(
        "config_version = 2\n{ZONE}[[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"192.168.1.10\"\nport = 2049\nzones = []\n"
    );
    let out = run_with_file(&["check", "--config"], &text)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("no zones"), "{}", stderr(&out));
    Ok(())
}

#[test]
fn check_refuses_an_nfs_listener_on_an_untrusted_zone() -> io::Result<()> {
    let text = "config_version = 2\n[[zone]]\nname = \"guest\"\ncidrs = [\"10.0.0.0/8\"]\n[[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"10.0.0.1\"\nport = 2049\nzones = [\"guest\"]\n";
    let out = run_with_file(&["check", "--config"], text)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("not marked trusted"),
        "{}",
        stderr(&out)
    );
    Ok(())
}

#[test]
fn check_refuses_overlapping_prefixes_of_different_zones() -> io::Result<()> {
    let text = "config_version = 2\n[[zone]]\nname = \"a\"\ncidrs = [\"10.0.0.0/8\"]\n[[zone]]\nname = \"b\"\ncidrs = [\"10.0.0.0/8\"]\n";
    let out = run_with_file(&["check", "--config"], text)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("ambiguous"), "{}", stderr(&out));
    Ok(())
}

#[test]
fn check_refuses_an_unknown_zone_name_in_a_listener() -> io::Result<()> {
    let text = format!(
        "config_version = 2\n{ZONE}[[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"192.168.1.10\"\nport = 2049\nzones = [\"lna\"]\n"
    );
    let out = run_with_file(&["check", "--config"], &text)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("unknown zone \"lna\""),
        "{}",
        stderr(&out)
    );
    Ok(())
}
