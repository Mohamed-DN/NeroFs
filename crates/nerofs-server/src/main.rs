// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! NeroFS server binary: the composition root that will wire the core, data planes, protocols
//! and management plane together.
//!
//! Status: **Implemented** for the command line, config validation and logging setup (WP-1.0,
//! WP-1.1). No storage or protocol service exists yet, so the server refuses to start; it never
//! pretends to serve anything.

use std::fs::File;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nerofs_core::config::{Config, LogConfig, LogFormat, LogLevel, MAX_CONFIG_BYTES};

/// Exit status for an invalid config or when asked to run while no service exists yet.
const EXIT_FAILURE: u8 = 1;
/// Exit status for invalid command-line usage.
const EXIT_USAGE: u8 = 2;

const USAGE: &str = "\
Usage: nerofs-server [OPTIONS]
       nerofs-server --config <PATH>
       nerofs-server check --config <PATH>

Commands:
  check          Validate the configuration file and exit

Options:
  --config <PATH>  Configuration file (docs/CONFIGURATION.md)
  -V, --version    Print version and exit
  -h, --help       Print this help and exit

NeroFS is in Phase 1 (foundation). No storage or protocol service is implemented yet.";

/// What the command line asked for.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Version,
    Help,
    RunWithoutConfig,
    Run(PathBuf),
    Check(PathBuf),
    Invalid(String),
}

fn parse<I: IntoIterator<Item = String>>(args: I) -> Command {
    let args: Vec<String> = args.into_iter().collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        [] => Command::RunWithoutConfig,
        ["-V" | "--version"] => Command::Version,
        ["-h" | "--help"] => Command::Help,
        ["--config", path] => Command::Run(PathBuf::from(path)),
        ["check", "--config", path] => Command::Check(PathBuf::from(path)),
        ["--config"] | ["check", "--config"] => {
            Command::Invalid("--config requires a path".to_owned())
        }
        ["check"] => Command::Invalid("check requires --config <PATH>".to_owned()),
        ["-V" | "--version" | "-h" | "--help", extra, ..]
        | ["--config", _, extra, ..]
        | ["check", "--config", _, extra, ..] => {
            Command::Invalid(format!("unexpected argument: {extra}"))
        }
        ["check", other, ..] | [other, ..] => {
            Command::Invalid(format!("unknown argument: {other}"))
        }
    }
}

/// Reads and decodes the config file; the error text names the path.
fn load_config(path: &Path) -> Result<Config, String> {
    let shown = path.display();
    let file = File::open(path).map_err(|e| format!("{shown}: cannot open: {e}"))?;
    // Read one byte past the limit so an oversized file is reported as such by the decoder.
    let limit = u64::try_from(MAX_CONFIG_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{shown}: cannot read: {e}"))?;
    Config::from_toml_bytes(&bytes).map_err(|e| format!("{shown}: {e}"))
}

/// Installs the process-wide tracing subscriber (the application owns globals, not the core).
fn init_logging(log: &LogConfig) -> Result<(), String> {
    let level = match log.level {
        LogLevel::Error => tracing::Level::ERROR,
        LogLevel::Warn => tracing::Level::WARN,
        LogLevel::Info => tracing::Level::INFO,
        LogLevel::Debug => tracing::Level::DEBUG,
        LogLevel::Trace => tracing::Level::TRACE,
    };
    let builder = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal());
    let installed = match log.format {
        LogFormat::Text => builder.try_init(),
        LogFormat::Json => builder.json().try_init(),
    };
    installed.map_err(|e| format!("cannot start logging: {e}"))
}

fn run(path: &Path) -> ExitCode {
    let config = match load_config(path) {
        Ok(c) => c,
        Err(message) => {
            eprintln!("nerofs-server: {message}");
            return ExitCode::from(EXIT_FAILURE);
        }
    };
    if let Err(message) = init_logging(&config.log) {
        eprintln!("nerofs-server: {message}");
        return ExitCode::from(EXIT_FAILURE);
    }
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        config = %path.display(),
        "nerofs-server starting"
    );
    tracing::error!("no service is implemented yet (Phase 1); refusing to start");
    ExitCode::from(EXIT_FAILURE)
}

fn check(path: &Path) -> ExitCode {
    match load_config(path) {
        Ok(_) => {
            println!("{}: configuration is valid", path.display());
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("nerofs-server: {message}");
            ExitCode::from(EXIT_FAILURE)
        }
    }
}

fn main() -> ExitCode {
    let command = match std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(args) => parse(args),
        Err(bad) => Command::Invalid(format!(
            "argument is not valid UTF-8: {}",
            bad.to_string_lossy()
        )),
    };
    match command {
        Command::Version => {
            println!("nerofs-server {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Command::Help => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Command::RunWithoutConfig => {
            eprintln!("nerofs-server: no service is implemented yet (Phase 1); refusing to start");
            ExitCode::from(EXIT_FAILURE)
        }
        Command::Run(path) => run(&path),
        Command::Check(path) => check(&path),
        Command::Invalid(message) => {
            eprintln!("nerofs-server: {message}\n\n{USAGE}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Command, parse};

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    fn invalid(list: &[&str]) -> String {
        match parse(args(list)) {
            Command::Invalid(m) => m,
            other => format!("not a usage error: {list:?} parsed as {other:?}"),
        }
    }

    #[test]
    fn no_arguments_means_run_without_config() {
        assert_eq!(parse(args(&[])), Command::RunWithoutConfig);
    }

    #[test]
    fn version_and_help_flags() {
        assert_eq!(parse(args(&["-V"])), Command::Version);
        assert_eq!(parse(args(&["--version"])), Command::Version);
        assert_eq!(parse(args(&["-h"])), Command::Help);
        assert_eq!(parse(args(&["--help"])), Command::Help);
    }

    #[test]
    fn config_and_check() {
        assert_eq!(
            parse(args(&["--config", "/etc/nerofs/nerofs.toml"])),
            Command::Run(PathBuf::from("/etc/nerofs/nerofs.toml"))
        );
        assert_eq!(
            parse(args(&["check", "--config", "a.toml"])),
            Command::Check(PathBuf::from("a.toml"))
        );
    }

    #[test]
    fn usage_errors() {
        assert_eq!(invalid(&["--serve"]), "unknown argument: --serve");
        assert_eq!(invalid(&["--version", "x"]), "unexpected argument: x");
        assert_eq!(invalid(&["--config"]), "--config requires a path");
        assert_eq!(invalid(&["check", "--config"]), "--config requires a path");
        assert_eq!(invalid(&["check"]), "check requires --config <PATH>");
        assert_eq!(invalid(&["check", "a.toml"]), "unknown argument: a.toml");
        assert_eq!(invalid(&["--config", "a", "b"]), "unexpected argument: b");
        assert_eq!(
            invalid(&["check", "--config", "a", "b"]),
            "unexpected argument: b"
        );
    }
}
