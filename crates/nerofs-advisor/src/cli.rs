// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The command line, parsed by hand like `nerofs-server` does (no CLI crate in the workspace).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use crate::probe::{FioMode, StoreSpec};
use crate::report::{
    Report, render_markdown, scrub_json, scrub_json_leftovers, scrub_leftovers, scrub_text,
};
use crate::roots::Roots;
use crate::run::{RunOptions, inventory, run};
use crate::thresholds::Thresholds;
use crate::workload::WorkloadKind;

/// Largest report or thresholds file the tool reads.
const MAX_INPUT_BYTES: u64 = 64 << 20;
/// Default byte cap per store: 1 GiB.
const DEFAULT_MAX_BYTES: u64 = 1 << 30;

const EXIT_FAILURE: u8 = 1;
const EXIT_USAGE: u8 = 2;

/// Help text.
pub const USAGE: &str = "\
Usage: nerofs-advisor <COMMAND> [OPTIONS]

Commands:
  inventory [--store [NAME=]PATH]...   What the machine is (read-only; nothing is written)
  run --scratch [NAME=]DIR...          Probe, benchmark, sample under load, decide, recommend
  report FILE                          Print a saved report.json as Markdown

Common options:
  --json             Print JSON instead of Markdown on standard output
  --out DIR          Write report.json and report.md into DIR (scrubbed)
  --label TEXT       Label stored in the report
  -V, --version      Print the version and exit
  -h, --help         Print this help and exit

run options:
  --scratch [NAME=]DIR      A scratch directory per store (repeatable). NAME is journal, metadata,
                            data or any word; without NAME the store is called scratch. The
                            directory must be empty and not be in a NeroFS dataset; it is created
                            if missing (its parent must exist). The advisor works in a new
                            directory of its own in it and removes that when the run ends.
  --duration SECONDS        Sampling window (default 60)
  --interval SECONDS        Sampling interval (default 1)
  --workload NAME           external (default; real clients), journal-mixed, cached-mixed
  --workload-threads N      Random-I/O threads per store for a built-in workload (default 2)
  --max-bytes SIZE          Bytes the advisor may write per store (default 1GiB; K, M, G, KiB, MiB, GiB)
  --thresholds FILE         advisor.toml overriding rule thresholds
  --fsync-iterations N      fsync benchmark operations per store (default 2000)
  --fio MODE                Run fio on each store: quick or full (default: off). fio may use at most
                            a quarter of --max-bytes
  --peer HOST[:PORT]        iperf3 server for the network benchmark (optional)

The advisor observes and recommends. It never changes system settings and never contacts the
hypervisor; operator commands in the report are templates for you to run.";

/// What the command line asked for.
#[derive(Debug, PartialEq)]
pub enum Command {
    /// `--help`.
    Help,
    /// `--version`.
    Version,
    /// `inventory`.
    Inventory(InventoryArgs),
    /// `run`.
    Run(RunArgs),
    /// `report FILE`.
    Report(ReportArgs),
}

/// Output options shared by the commands.
#[derive(Debug, Default, PartialEq)]
pub struct OutputArgs {
    /// Print JSON instead of Markdown.
    pub json: bool,
    /// Directory for `report.json` and `report.md`.
    pub out: Option<PathBuf>,
    /// Label stored in the report.
    pub label: Option<String>,
}

/// `inventory` arguments.
#[derive(Debug, PartialEq)]
pub struct InventoryArgs {
    /// Stores to look at.
    pub stores: Vec<(String, PathBuf)>,
    /// Output options.
    pub output: OutputArgs,
}

/// `run` arguments.
#[derive(Debug, PartialEq)]
pub struct RunArgs {
    /// Scratch directories by store.
    pub scratch: Vec<(String, PathBuf)>,
    /// Sampling window in seconds.
    pub duration: u64,
    /// Sampling interval in seconds.
    pub interval: u64,
    /// The workload.
    pub workload: WorkloadKind,
    /// Random-I/O threads per store.
    pub threads: u32,
    /// Byte cap per store.
    pub max_bytes: u64,
    /// `advisor.toml`.
    pub thresholds: Option<PathBuf>,
    /// fsync benchmark operations.
    pub fsync_iterations: u32,
    /// fio mode (off unless asked for).
    pub fio: FioMode,
    /// iperf3 peer.
    pub peer: Option<String>,
    /// Output options.
    pub output: OutputArgs,
}

/// `report` arguments.
#[derive(Debug, PartialEq)]
pub struct ReportArgs {
    /// The report.json to print.
    pub file: PathBuf,
}

/// Parses a size such as `1GiB`, `512M`, `4096`.
///
/// # Errors
///
/// A message when the text is not a number with an optional binary or decimal-looking suffix.
pub fn parse_size(text: &str) -> Result<u64, String> {
    let t = text.trim();
    let digits = t.bytes().take_while(u8::is_ascii_digit).count();
    let (num, unit) = t.split_at(digits);
    let n: u64 = num.parse().map_err(|_| format!("invalid size: {text}"))?;
    let mult: u64 = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1 << 10,
        "m" | "mb" | "mib" => 1 << 20,
        "g" | "gb" | "gib" => 1 << 30,
        _ => return Err(format!("invalid size unit in {text}")),
    };
    n.checked_mul(mult)
        .ok_or_else(|| format!("size too large: {text}"))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Splits `NAME=PATH` (or a bare `PATH`, named `scratch`).
fn parse_store(arg: &str) -> (String, PathBuf) {
    match arg.split_once('=') {
        Some((name, path)) if valid_name(name) && !path.is_empty() => {
            (name.to_owned(), PathBuf::from(path))
        }
        _ => ("scratch".to_owned(), PathBuf::from(arg)),
    }
}

fn int_in(flag: &str, value: &str, lo: u64, hi: u64) -> Result<u64, String> {
    let n: u64 = value
        .parse()
        .map_err(|_| format!("{flag} needs a whole number, got {value}"))?;
    if (lo..=hi).contains(&n) {
        Ok(n)
    } else {
        Err(format!("{flag} must be between {lo} and {hi}"))
    }
}

/// Parses the command line (without the program name).
///
/// # Errors
///
/// A usage message.
pub fn parse<I: IntoIterator<Item = String>>(args: I) -> Result<Command, String> {
    let args: Vec<String> = args.into_iter().collect();
    let mut it = args.iter().map(String::as_str);
    let Some(first) = it.next() else {
        return Err("a command is required (inventory, run, report)".to_owned());
    };
    match first {
        "-h" | "--help" => return Ok(Command::Help),
        "-V" | "--version" => return Ok(Command::Version),
        _ => {}
    }
    let mut output = OutputArgs::default();
    let mut stores: Vec<(String, PathBuf)> = Vec::new();
    let mut run = RunArgs {
        scratch: Vec::new(),
        duration: 60,
        interval: 1,
        workload: WorkloadKind::External,
        threads: 2,
        max_bytes: DEFAULT_MAX_BYTES,
        thresholds: None,
        fsync_iterations: 2000,
        fio: FioMode::Off,
        peer: None,
        output: OutputArgs::default(),
    };
    let mut file: Option<PathBuf> = None;
    while let Some(arg) = it.next() {
        let mut value = |flag: &str| -> Result<&str, String> {
            it.next().ok_or_else(|| format!("{flag} requires a value"))
        };
        match (first, arg) {
            (_, "--json") => output.json = true,
            (_, "--out") => output.out = Some(PathBuf::from(value("--out")?)),
            (_, "--label") => output.label = Some(value("--label")?.to_owned()),
            ("inventory", "--store") => stores.push(parse_store(value("--store")?)),
            ("run", "--scratch") => run.scratch.push(parse_store(value("--scratch")?)),
            ("run", "--duration") => {
                run.duration = int_in("--duration", value("--duration")?, 1, 3600)?
            }
            ("run", "--interval") => {
                run.interval = int_in("--interval", value("--interval")?, 1, 60)?
            }
            ("run", "--workload") => {
                let v = value("--workload")?;
                run.workload = WorkloadKind::parse(v).ok_or_else(|| {
                    format!("unknown workload {v} (external, journal-mixed, cached-mixed)")
                })?;
            }
            ("run", "--workload-threads") => {
                run.threads = u32::try_from(int_in(
                    "--workload-threads",
                    value("--workload-threads")?,
                    1,
                    64,
                )?)
                .map_err(|_| "--workload-threads out of range".to_owned())?;
            }
            ("run", "--max-bytes") => {
                let v = parse_size(value("--max-bytes")?)?;
                if !(1 << 20..=1 << 40).contains(&v) {
                    return Err("--max-bytes must be between 1MiB and 1TiB".to_owned());
                }
                run.max_bytes = v;
            }
            ("run", "--thresholds") => run.thresholds = Some(PathBuf::from(value("--thresholds")?)),
            ("run", "--fsync-iterations") => {
                run.fsync_iterations = u32::try_from(int_in(
                    "--fsync-iterations",
                    value("--fsync-iterations")?,
                    10,
                    1_000_000,
                )?)
                .map_err(|_| "--fsync-iterations out of range".to_owned())?;
            }
            ("run", "--fio") => {
                let v = value("--fio")?;
                run.fio = FioMode::parse(v)
                    .ok_or_else(|| format!("unknown fio mode {v} (off, quick, full)"))?;
            }
            ("run", "--peer") => run.peer = Some(value("--peer")?.to_owned()),
            ("report", f) if !f.starts_with('-') && file.is_none() => file = Some(PathBuf::from(f)),
            _ => return Err(format!("unknown or misplaced argument: {arg}")),
        }
    }
    match first {
        "inventory" => Ok(Command::Inventory(InventoryArgs { stores, output })),
        "run" => {
            if run.scratch.is_empty() {
                return Err("run needs at least one --scratch [NAME=]DIR".to_owned());
            }
            if run.interval > run.duration {
                return Err("--interval must not exceed --duration".to_owned());
            }
            run.output = output;
            Ok(Command::Run(run))
        }
        "report" => file
            .map(|file| Command::Report(ReportArgs { file }))
            .ok_or_else(|| "report needs a FILE".to_owned()),
        other => Err(format!("unknown command: {other}")),
    }
}

fn read_limited(path: &Path) -> Result<String, String> {
    let file =
        std::fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut text = String::new();
    file.take(MAX_INPUT_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if text.len() as u64 > MAX_INPUT_BYTES {
        return Err(format!(
            "{} is larger than {MAX_INPUT_BYTES} bytes",
            path.display()
        ));
    }
    Ok(text)
}

fn scrubber_names() -> (Option<String>, Option<String>) {
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|h| h.trim().to_owned());
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .ok();
    (host, user)
}

/// Prints (and optionally saves) a report. Returns the exit status of the output step.
fn emit(report: &Report, output: &OutputArgs) -> Result<(), String> {
    let (host, user) = scrubber_names();
    let (host, user) = (host.as_deref(), user.as_deref());
    let json = report
        .to_json()
        .map_err(|e| e.to_string())
        .map(|t| scrub_json(&t, host, user))?;
    let markdown = scrub_text(&render_markdown(report), host, user);
    // Look again at what is about to leave: a leftover refuses the output instead of writing it.
    let mut left = scrub_json_leftovers(&json, host, user);
    left.extend(scrub_leftovers(&markdown, host, user));
    if !left.is_empty() {
        left.sort();
        left.dedup();
        return Err(format!(
            "the report still contains {} after scrubbing; nothing was written",
            left.join(", ")
        ));
    }
    if let Some(dir) = &output.out {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create the output directory: {e}"))?;
        std::fs::write(dir.join("report.json"), &json)
            .map_err(|e| format!("cannot write report.json: {e}"))?;
        std::fs::write(dir.join("report.md"), &markdown)
            .map_err(|e| format!("cannot write report.md: {e}"))?;
        eprintln!("nerofs-advisor: wrote report.json and report.md");
    }
    if output.json {
        println!("{json}");
    } else {
        println!("{markdown}");
    }
    Ok(())
}

fn load_thresholds(path: Option<&Path>) -> Result<(Thresholds, bool), String> {
    match path {
        None => Ok((Thresholds::default(), false)),
        Some(p) => {
            let text = read_limited(p)?;
            Thresholds::from_toml(&text)
                .map(|t| (t, true))
                .map_err(|e| e.to_string())
        }
    }
}

fn specs(list: &[(String, PathBuf)]) -> Vec<StoreSpec> {
    list.iter()
        .map(|(name, path)| StoreSpec {
            name: name.clone(),
            path: path.clone(),
        })
        .collect()
}

/// Runs the command line and returns the process exit status.
pub fn main_with<I: IntoIterator<Item = String>>(args: I) -> ExitCode {
    let command = match parse(args) {
        Ok(c) => c,
        Err(message) => {
            eprintln!("nerofs-advisor: {message}\n\n{USAGE}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let result: Result<u8, String> = match command {
        Command::Help => {
            println!("{USAGE}");
            Ok(0)
        }
        Command::Version => {
            println!("nerofs-advisor {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        Command::Report(a) => read_limited(&a.file)
            .and_then(|t| Report::from_json(&t).map_err(|e| e.to_string()))
            .map(|r| {
                println!("{}", render_markdown(&r));
                0
            }),
        Command::Inventory(a) => {
            let report = inventory(
                Roots::system(),
                specs(&a.stores),
                &Thresholds::default(),
                a.output.label.clone(),
            );
            emit(&report, &a.output).map(|()| 0)
        }
        Command::Run(a) => {
            load_thresholds(a.thresholds.as_deref()).and_then(|(thresholds, from_file)| {
                let opts = RunOptions {
                    roots: Roots::system(),
                    stores: specs(&a.scratch),
                    max_bytes: a.max_bytes,
                    duration: Duration::from_secs(a.duration),
                    interval: Duration::from_secs(a.interval),
                    workload: a.workload,
                    threads: a.threads,
                    fio: a.fio,
                    peer: a.peer.clone(),
                    fsync_iterations: a.fsync_iterations,
                    thresholds,
                    thresholds_file: from_file,
                    label: a.output.label.clone(),
                };
                let outcome = run(opts).map_err(|e| e.to_string())?;
                emit(&outcome.report, &a.output)?;
                for w in &outcome.warnings {
                    eprintln!("nerofs-advisor: warning: {w}");
                }
                Ok(u8::from(!outcome.warnings.is_empty()))
            })
        }
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("nerofs-advisor: {message}");
            ExitCode::from(EXIT_FAILURE)
        }
    }
}
