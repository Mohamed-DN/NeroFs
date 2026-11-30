// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! NeroFS server binary: the composition root that will wire the core, data planes, protocols
//! and management plane together.
//!
//! Status: **Planned**. In Phase 1 step 1.0 the binary only answers `--version` and `--help`.
//! Started without arguments it refuses to run, because no service is implemented yet; it
//! never pretends to serve anything.

use std::process::ExitCode;

/// Exit status when the server is asked to run but no service exists yet.
const EXIT_NOT_IMPLEMENTED: u8 = 1;
/// Exit status for invalid command-line usage.
const EXIT_USAGE: u8 = 2;

const USAGE: &str = "\
Usage: nerofs-server [OPTIONS]

Options:
  -V, --version  Print version and exit
  -h, --help     Print this help and exit

NeroFS is in Phase 1 (foundation). No storage or protocol service is implemented yet.";

/// What the command line asked for.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Version,
    Help,
    Run,
    Invalid(String),
}

fn parse<I: IntoIterator<Item = String>>(args: I) -> Command {
    let mut args = args.into_iter();
    let command = match args.next().as_deref() {
        None => Command::Run,
        Some("-V" | "--version") => Command::Version,
        Some("-h" | "--help") => Command::Help,
        Some(other) => return Command::Invalid(format!("unknown argument: {other}")),
    };
    match args.next() {
        None => command,
        Some(extra) => Command::Invalid(format!("unexpected argument: {extra}")),
    }
}

fn main() -> ExitCode {
    match parse(std::env::args().skip(1)) {
        Command::Version => {
            println!("nerofs-server {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Command::Help => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Command::Run => {
            eprintln!("nerofs-server: no service is implemented yet (Phase 1); refusing to start");
            ExitCode::from(EXIT_NOT_IMPLEMENTED)
        }
        Command::Invalid(message) => {
            eprintln!("nerofs-server: {message}\n\n{USAGE}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Command, parse};

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn no_arguments_means_run() {
        assert_eq!(parse(args(&[])), Command::Run);
    }

    #[test]
    fn version_flags() {
        assert_eq!(parse(args(&["-V"])), Command::Version);
        assert_eq!(parse(args(&["--version"])), Command::Version);
    }

    #[test]
    fn help_flags() {
        assert_eq!(parse(args(&["-h"])), Command::Help);
        assert_eq!(parse(args(&["--help"])), Command::Help);
    }

    #[test]
    fn unknown_and_extra_arguments_are_invalid() {
        assert!(matches!(parse(args(&["--serve"])), Command::Invalid(_)));
        assert!(matches!(
            parse(args(&["--version", "x"])),
            Command::Invalid(_)
        ));
    }
}
