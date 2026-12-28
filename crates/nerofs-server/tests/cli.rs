// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Black-box tests of the `nerofs-server` command line (WP-1.0 criterion 2, WP-1.1 criterion 6).

use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};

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

const ZONE: &str = "[[zone]]\nname = \"lan\"\ntrusted = true\ncidrs = [\"192.0.2.0/24\"]\n";

#[test]
fn check_accepts_zones_and_a_listener() -> io::Result<()> {
    let text = format!(
        "config_version = 2\n{ZONE}[[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"192.0.2.10\"\nport = 2049\nzones = [\"lan\"]\n"
    );
    let out = run_with_file(&["check", "--config"], &text)?;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    Ok(())
}

#[test]
fn check_refuses_a_listener_without_zones() -> io::Result<()> {
    let text = format!(
        "config_version = 2\n{ZONE}[[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"192.0.2.10\"\nport = 2049\nzones = []\n"
    );
    let out = run_with_file(&["check", "--config"], &text)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("no zones"), "{}", stderr(&out));
    Ok(())
}

#[test]
fn check_refuses_an_nfs_listener_on_an_untrusted_zone() -> io::Result<()> {
    let text = "config_version = 2\n[[zone]]\nname = \"guest\"\ncidrs = [\"198.51.100.0/24\"]\n[[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"198.51.100.1\"\nport = 2049\nzones = [\"guest\"]\n";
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
    let text = "config_version = 2\n[[zone]]\nname = \"a\"\ncidrs = [\"198.51.100.0/24\"]\n[[zone]]\nname = \"b\"\ncidrs = [\"198.51.100.0/24\"]\n";
    let out = run_with_file(&["check", "--config"], text)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("ambiguous"), "{}", stderr(&out));
    Ok(())
}

#[test]
fn check_refuses_an_unknown_zone_name_in_a_listener() -> io::Result<()> {
    let text = format!(
        "config_version = 2\n{ZONE}[[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"192.0.2.10\"\nport = 2049\nzones = [\"lna\"]\n"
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

#[cfg(unix)]
#[test]
fn check_validates_dataset_directories_and_existing_secret_files() -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let base = tempfile::tempdir()?;
    let j = base.path().join("journal");
    let m = base.path().join("metadata");
    let d = base.path().join("data");
    let cfg = format!(
        "config_version = 2\n{ZONE}\
         [[dataset]]\nname = \"main\"\n\
         journal_dir = \"{}\"\nmetadata_dir = \"{}\"\ndata_dir = \"{}\"\n",
        j.display(),
        m.display(),
        d.display()
    );

    // Missing directories are reported as "will be created", not errors.
    let out = run_with_file(&["check", "--config"], &cfg)?;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("will be created"), "{stdout}");
    assert!(stdout.contains("configuration is valid"), "{stdout}");
    assert!(!stdout.contains("export"), "{stdout}");

    // So is an export below the root of a dataset that is not there yet.
    let export = "[[export]]\nname = \"proj\"\ndataset = \"main\"\nzones = [\"lan\"]\npath = ";
    for (path, noted) in [("/projects", true), ("/", false)] {
        let out = run_with_file(
            &["check", "--config"],
            &format!("{cfg}{export}\"{path}\"\n"),
        )?;
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let stdout = String::from_utf8_lossy(&out.stdout);
        let note = "/projects does not exist in the new dataset \"main\"";
        assert_eq!(stdout.contains(note), noted, "{stdout}");
    }

    // Group-writable directory is refused with the same message as serve.
    for dir in [&j, &m, &d] {
        std::fs::create_dir(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    std::fs::set_permissions(&j, std::fs::Permissions::from_mode(0o775))?;
    let out = run_with_file(&["check", "--config"], &cfg)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("writable by group or others"),
        "{}",
        stderr(&out)
    );
    std::fs::set_permissions(&j, std::fs::Permissions::from_mode(0o700))?;

    // Existing bad-mode dataset-id is refused.
    let id_path = m.join("dataset-id");
    std::fs::write(&id_path, "0123456789abcdef0123456789abcdef\n")?;
    std::fs::set_permissions(&id_path, std::fs::Permissions::from_mode(0o644))?;
    let out = run_with_file(&["check", "--config"], &cfg)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("accessible by group or others"),
        "{}",
        stderr(&out)
    );

    // Valid mode-600 dataset-id and malformed nfs-handle-keys are checked.
    std::fs::set_permissions(&id_path, std::fs::Permissions::from_mode(0o600))?;
    let key_path = m.join("nfs-handle-keys");
    std::fs::write(&key_path, "not a key\n")?;
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    let out = run_with_file(&["check", "--config"], &cfg)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("nfs-handle-keys"), "{}", stderr(&out));

    // Valid populated directories pass.
    std::fs::write(
        &key_path,
        "1 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\n",
    )?;
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    let out = run_with_file(&["check", "--config"], &cfg)?;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    Ok(())
}

#[test]
fn verify_packs_answers_with_one_object() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("0000000000000001.nfpk"), b"no pack")?;
    let ask = |names: &str| -> io::Result<Output> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_nerofs-server"))
            .args(["verify-packs", "--dir"])
            .arg(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut to) = child.stdin.take() {
            to.write_all(names.as_bytes())?;
        }
        child.wait_with_output()
    };
    let out = ask("0000000000000001.nfpk\n")?;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let answer: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(answer["checked"], 1);
    assert_eq!(answer["damaged"][0]["name"], "0000000000000001.nfpk");
    assert!(answer["damaged"][0]["reason"].is_string());
    // Nothing on the output that could be taken for an answer.
    for names in ["../0000000000000001.nfpk\n", "0000000000000002.nfpk\n"] {
        let out = ask(names)?;
        assert_eq!((out.status.code(), out.stdout.len()), (Some(1), 0));
        assert!(!stderr(&out).is_empty());
    }
    Ok(())
}
