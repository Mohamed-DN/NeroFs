// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! NeroFS server binary: the composition root that wires the core, the network gate and (in later
//! work packages) the data planes and protocol handlers together.
//!
//! Status: **Implemented** for the command line, config validation, logging, the network gate
//! and the server lifecycle (WP-1.0, WP-1.1, WP-MB1). The NFSv3, MOUNT v3 and rpcbind handlers exist (WP-MB2); a
//! listener for a protocol without a handler is refused at start; the default configuration
//! opens nothing and waits for a signal. The server never pretends to serve anything.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use nerofs_core::config::{
    Config, LogConfig, LogFormat, MAX_CONFIG_BYTES, ProfileConfig, Protocol,
};
use nerofs_core::{Error, ErrorKind};
use nerofs_server::{
    AdminChannel, AlertFiles, Alerts, DRAIN_TIMEOUT, HandlerRegistry, KeyCopyReport,
    MetricsHandler, NeroNetAlerts, NfsStack, OpenDataset, RootKeySource, Server, ServerOptions,
    StorageServices, WORKER, check_datasets, check_root_key, generate_kek_file, give_up_key_copies,
    harden_process, log_filter, prepare_key_copies, restore_keys, run_worker, save_key_copy,
    semantic_profile, shares, stop_waiting_for_workers, use_worker_processes, verify_copies,
    verify_packs, workers_left,
};
use nerofs_storage::{BlockingPool, BlockingPoolConfig, IoBackend};
use nerofs_vfs::data_native::MAX_DIRTY_FILES;

/// Exit status for an invalid config or a server that could not start.
const EXIT_FAILURE: u8 = 1;
/// Time for calls that still wait for a disk once everything else has ended.
const BLOCKING_GRACE: Duration = Duration::from_secs(5);
/// Exit status for invalid command-line usage.
const EXIT_USAGE: u8 = 2;

const USAGE: &str = "\
Usage: nerofs-server serve --config <PATH>
       nerofs-server check --config <PATH>
       nerofs-server keygen --out <PATH>
       nerofs-server switch-profile --config <PATH> --dataset <NAME> --to <PROFILE>
       nerofs-server verify-copy --config <PATH>
       nerofs-server verify-packs --dir <DIR>
       nerofs-server key-copy prepare --config <PATH> [--holder <NAME>] [--take-over]
       nerofs-server key-copy check --config <PATH> [--holder <NAME>] --kek <FILE>
       nerofs-server key-copy save --config <PATH> --dataset <NAME>
       nerofs-server key-copy restore --config <PATH> --dataset <NAME> [--from <DIR>]
                      [--accept-older-keys]
       nerofs-server key-copy give-up --config <PATH> --dataset <NAME> --id <ID>
       nerofs-server --version | --help

Commands:
  serve          Start the server: open the configured listeners and run until SIGTERM
  check          Validate the configuration file and exit
  keygen         Create the root key file of a local-file key holder (never overwrites)
  switch-profile Change the file name rules of a dataset (posix, windows or mixed); the
                 server must be stopped
  verify-copy    Check that every file in a restored copy has its data (not for live datasets)
  verify-packs   For nerofs-backup: check the pack files of <DIR> whose names come on the
                 standard input, one per line. It needs no keys, and the server may run
  key-copy       Copies of the keys of encrypted datasets, without which no backup opens
                 (docs/OPERATIONS.md, section 6.2). All but check need the server to be stopped:
                 prepare makes copy_dir the place for them; check tries the root key that you
                 keep elsewhere (- reads it from the standard input); save writes a copy, and
                 restore gives a restored dataset its keys, both for nerofs-backup; give-up ends
                 the copies of one dataset

Options:
  --config <PATH>  Configuration file (docs/CONFIGURATION.md)
  -V, --version    Print version and exit
  -h, --help       Print this help and exit

A listener accepts only peers of the zones bound to it (ADR-0008). The default configuration
opens no listener. The nfs protocol serves NFSv3 (all procedures except MKNOD) and MOUNT v3;
the rpcbind protocol serves minimal TCP rpcbind for this server's NFS listener; the metrics
protocol serves /healthz, /readyz and /metrics over HTTP, on a loopback address by default.";

/// What the command line asked for.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Version,
    Help,
    Serve(PathBuf),
    Check(PathBuf),
    Keygen(PathBuf),
    SwitchProfile {
        config: PathBuf,
        dataset: String,
        to: ProfileConfig,
    },
    VerifyCopy(PathBuf),
    VerifyPacks(PathBuf),
    KeyCopy(PathBuf, KeyCopyCommand),
    /// Not for people: [`WORKER`].
    Worker,
    Invalid(String),
}

/// `nerofs-server key-copy ...`
#[derive(Debug, PartialEq, Eq)]
enum KeyCopyCommand {
    Prepare {
        holder: Option<String>,
        take_over: bool,
    },
    Save {
        dataset: String,
    },
    Check {
        holder: Option<String>,
        key: RootKeySource,
    },
    GiveUp {
        dataset: String,
        id: String,
    },
    Restore {
        dataset: String,
        from: Option<PathBuf>,
        accept_older_keys: bool,
    },
}

/// `args` after `key-copy`.
fn parse_key_copy(args: &[&str]) -> Result<Command, String> {
    let (verb, mut rest) = args
        .split_first()
        .ok_or("key-copy needs prepare, save, check, give-up or restore")?;
    let known: &[&str] = match *verb {
        "prepare" => &["--config", "--holder"],
        "save" => &["--config", "--dataset"],
        "check" => &["--config", "--holder", "--kek"],
        "give-up" => &["--config", "--dataset", "--id"],
        "restore" => &["--config", "--dataset", "--from"],
        other => return Err(format!("unknown command: key-copy {other}")),
    };
    let mut given: BTreeMap<&str, &str> = BTreeMap::new();
    let (mut take_over, mut accept_older_keys) = (false, false);
    while let Some((name, after)) = rest.split_first() {
        rest = after;
        if *name == "--take-over" && *verb == "prepare" && !take_over {
            take_over = true;
            continue;
        }
        if *name == "--accept-older-keys" && *verb == "restore" && !accept_older_keys {
            accept_older_keys = true;
            continue;
        }
        if !known.contains(name) {
            return Err(format!("unknown argument: {name}"));
        }
        let (value, after) = rest
            .split_first()
            .ok_or_else(|| format!("{name} requires a value"))?;
        rest = after;
        if given.insert(name, value).is_some() {
            return Err(format!("{name} is given twice"));
        }
    }
    let may = |name: &str| given.get(name).map(|v| (*v).to_owned());
    let need = |name: &str| may(name).ok_or_else(|| format!("key-copy {verb} requires {name}"));
    let config = PathBuf::from(need("--config")?);
    let command = match *verb {
        "prepare" => KeyCopyCommand::Prepare {
            holder: may("--holder"),
            take_over,
        },
        "save" => KeyCopyCommand::Save {
            dataset: need("--dataset")?,
        },
        "check" => KeyCopyCommand::Check {
            holder: may("--holder"),
            key: match need("--kek")?.as_str() {
                "-" => RootKeySource::Stdin,
                path => RootKeySource::File(PathBuf::from(path)),
            },
        },
        "give-up" => KeyCopyCommand::GiveUp {
            dataset: need("--dataset")?,
            id: need("--id")?,
        },
        _ => KeyCopyCommand::Restore {
            dataset: need("--dataset")?,
            from: may("--from").map(PathBuf::from),
            accept_older_keys,
        },
    };
    Ok(Command::KeyCopy(config, command))
}

fn parse<I: IntoIterator<Item = String>>(args: I) -> Command {
    let args: Vec<String> = args.into_iter().collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        [] => Command::Invalid("no command given (use `serve --config <PATH>`)".to_owned()),
        [WORKER] => Command::Worker,
        ["-V" | "--version"] => Command::Version,
        ["-h" | "--help"] => Command::Help,
        ["serve", "--config", path] => Command::Serve(PathBuf::from(path)),
        ["check", "--config", path] => Command::Check(PathBuf::from(path)),
        ["verify-copy", "--config", path] => Command::VerifyCopy(PathBuf::from(path)),
        ["verify-packs", "--dir", dir] => Command::VerifyPacks(PathBuf::from(dir)),
        ["verify-packs", ..] => Command::Invalid("verify-packs requires --dir <DIR>".to_owned()),
        ["key-copy", rest @ ..] => parse_key_copy(rest).unwrap_or_else(Command::Invalid),
        ["keygen", "--out", path] => Command::Keygen(PathBuf::from(path)),
        ["keygen", ..] => Command::Invalid("keygen requires --out <PATH>".to_owned()),
        [
            "switch-profile",
            "--config",
            path,
            "--dataset",
            name,
            "--to",
            profile,
        ] => {
            let to = match *profile {
                "posix" => ProfileConfig::Posix,
                "windows" => ProfileConfig::Windows,
                "mixed" => ProfileConfig::Mixed,
                other => return Command::Invalid(format!("unknown profile: {other}")),
            };
            Command::SwitchProfile {
                config: PathBuf::from(path),
                dataset: (*name).to_owned(),
                to,
            }
        }
        ["switch-profile", ..] => Command::Invalid(
            "switch-profile requires --config <PATH> --dataset <NAME> --to <PROFILE>".to_owned(),
        ),
        ["--config", ..] => {
            Command::Invalid("use `serve --config <PATH>` to start the server".to_owned())
        }
        ["serve" | "check" | "verify-copy", "--config"] => {
            Command::Invalid("--config requires a path".to_owned())
        }
        ["serve"] => Command::Invalid("serve requires --config <PATH>".to_owned()),
        ["check"] => Command::Invalid("check requires --config <PATH>".to_owned()),
        ["verify-copy"] => Command::Invalid("verify-copy requires --config <PATH>".to_owned()),
        ["-V" | "--version" | "-h" | "--help", extra, ..]
        | ["serve" | "check" | "verify-copy", "--config", _, extra, ..] => {
            Command::Invalid(format!("unexpected argument: {extra}"))
        }
        ["serve" | "check" | "verify-copy", other, ..] | [other, ..] => {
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
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;

    let filter = log_filter(log.level);
    let ansi = std::io::stderr().is_terminal();
    let layer = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(ansi);
    let installed = match log.format {
        LogFormat::Text => tracing_subscriber::registry()
            .with(layer.with_filter(filter))
            .try_init(),
        LogFormat::Json => tracing_subscriber::registry()
            .with(layer.json().with_filter(filter))
            .try_init(),
    };
    installed.map_err(|e| format!("cannot start logging: {e}"))
}

/// Completes on SIGTERM or SIGINT (Ctrl-C elsewhere). The handlers are installed when this is
/// called, so a signal that arrives afterwards is never lost.
#[cfg(unix)]
fn shutdown_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = term.recv() => tracing::info!("SIGTERM received"),
            _ = int.recv() => tracing::info!("SIGINT received"),
        }
        stop_waiting_for_workers();
    })
}

#[cfg(not(unix))]
fn shutdown_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    Ok(async {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("Ctrl-C received");
    })
}

/// The server's own directory, if it was given one.
fn state_dir() -> Option<PathBuf> {
    std::env::var_os("STATE_DIRECTORY").and_then(|v| Alerts::state_dir(&v))
}

async fn serve_async(config: Config) -> Result<(), String> {
    // Signal handlers first: a SIGTERM during a long journal replay is then kept and acted on
    // once the datasets are open, instead of killing the process mid-recovery (I-1).
    let signal = shutdown_signal().map_err(|e| format!("cannot install signal handlers: {e}"))?;
    // Datasets open (and recover) before any listener binds. One that does not open is reported in
    // the log and by the metrics endpoint, and the others are served.
    let stack =
        NfsStack::open_with_state(&config, state_dir().as_deref()).map_err(|e| e.to_string())?;
    let mut handlers = HandlerRegistry::new();
    stack.register(&mut handlers);
    let metrics = MetricsHandler::new(
        stack.health_sources(),
        stack.failed().iter().map(|f| f.id).collect(),
    );
    handlers.register(Protocol::Metrics, Arc::new(metrics.clone()));
    let started = async {
        let server = Server::start(&config, &handlers, ServerOptions::default()).await?;
        let admin = config
            .admin
            .as_ref()
            .map(|a| {
                let datasets = stack.admin_datasets();
                let mut channel = AdminChannel::start(&a.socket, datasets, stack.failed())?;
                channel.publish_exports(&config, stack.exports());
                if let Some(view) = &a.view_socket {
                    channel.open_view(view, shares(&config))?;
                }
                if let Some(s) = &config.spaces {
                    channel.publish_spaces(&s.dataset, stack.spaces());
                    if let Some(socket) = &s.socket {
                        channel.open_spaces(socket)?;
                    }
                }
                if let Some(socket) = &a.versions_socket {
                    let shares = a.versions_shares.clone();
                    channel.open_versions(socket, shares, stack.exports())?;
                }
                if let Some(socket) = config.audit.as_ref().and_then(|a| a.socket.as_ref()) {
                    channel.open_audit(socket)?;
                }
                Ok::<_, nerofs_core::Error>(channel)
            })
            .transpose()?;
        Ok((server, admin))
    };
    let started = started.await.map_err(|e: nerofs_core::Error| e.to_string());
    let (server, admin) = match started {
        Ok(both) => both,
        Err(message) => {
            drop(handlers);
            if let Err(e) = stack.close() {
                tracing::error!(error = %e, "dataset not closed cleanly");
            }
            return Err(message);
        }
    };
    if config.listeners.is_empty() {
        tracing::warn!("no listener configured; nothing is served");
    }
    stack.publish_ports(&server.local_addrs());
    metrics.publish_gate_stats(server.stats());
    // systemd names the directory; started by hand, the list is not kept over a restart.
    let note = |variable: &str| {
        std::env::var_os(variable)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let files = AlertFiles {
        state_dir: state_dir(),
        // The unit of the package names them, where the units for the backup and for the disks write them.
        backup_note: note("NEROFS_BACKUP_NOTE"),
        disk_note: note("NEROFS_DISK_NOTE"),
    };
    let state_dir = files.state_dir.clone();
    let alerts = Alerts::start(&config, &stack, files)
        .inspect_err(|e| tracing::error!(error = %e, "cannot watch for alerts"))
        .ok();
    // Without the thread the metrics and the status say that nobody looks.
    let open_alerts = alerts.as_ref().map(Alerts::open).unwrap_or_default();
    if let Some(admin) = &admin {
        admin.publish_alerts(open_alerts.clone());
    }
    let names = config.datasets.iter().map(|d| d.name.clone()).collect();
    let (neronet, sending) = NeroNetAlerts::start(state_dir.as_deref(), names, open_alerts.clone());
    if let Some(admin) = &admin {
        admin.publish_neronet(neronet);
    }
    metrics.publish_alerts(open_alerts);
    let handle = server.shutdown_handle();
    let stop = async move {
        signal.await;
        handle.shutdown();
        if let Some(admin) = admin {
            admin.stop(DRAIN_TIMEOUT).await;
        }
    };
    tracing::info!(listeners = config.listeners.len(), "nerofs-server ready");
    let (report, ()) = tokio::join!(server.run(), stop);
    // The handlers hold the datasets: release them, then close (journal sync, apply, checkpoint).
    drop(handlers);
    sending.stop().await;
    drop(alerts);
    let closed = stack.close();
    tracing::info!(aborted = report.aborted, "nerofs-server stopped");
    closed.map_err(|e| format!("shutdown: {e}"))
}

fn serve(path: &Path) -> ExitCode {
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
    harden_process();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "cannot start the async runtime");
            return ExitCode::from(EXIT_FAILURE);
        }
    };
    let served = runtime.block_on(serve_async(config));
    // A count of a large dataset, or a disk that hangs, must not keep the process: what was
    // acknowledged is in the journal.
    runtime.shutdown_timeout(BLOCKING_GRACE);
    for pid in workers_left() {
        tracing::warn!(
            pid,
            "the disk of copy_dir hangs, and a process still waits for it. Until it ends, every disk of NeroFS stays in use, also after umount"
        );
    }
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            tracing::error!("{message}");
            ExitCode::from(EXIT_FAILURE)
        }
    }
}

fn check(path: &Path) -> ExitCode {
    let config = match load_config(path) {
        Ok(c) => c,
        Err(message) => {
            eprintln!("nerofs-server: {message}");
            return ExitCode::from(EXIT_FAILURE);
        }
    };
    // It reads the secret files.
    harden_process();
    match check_datasets(&config) {
        Ok(notes) => {
            for note in notes {
                println!("{note}");
            }
            println!("{}: configuration is valid", path.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("nerofs-server: {e}");
            ExitCode::from(EXIT_FAILURE)
        }
    }
}

fn keygen(path: &Path) -> ExitCode {
    harden_process();
    match generate_kek_file(path) {
        Ok(()) => {
            println!(
                "{}: root key created. Keep a copy in a safe place away from this machine: without it the encrypted data cannot be read.",
                path.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("nerofs-server: {e}");
            ExitCode::from(EXIT_FAILURE)
        }
    }
}

fn verify_copy(path: &Path) -> ExitCode {
    let reports = load_config(path).and_then(|config| {
        init_logging(&config.log)?;
        harden_process();
        verify_copies(&config).map_err(|e| e.to_string())
    });
    match reports {
        Ok(reports) => {
            let mut damaged = 0;
            for r in &reports {
                damaged += r.damaged;
                for line in &r.listed {
                    eprintln!("dataset \"{}\": damaged: {line}", r.dataset);
                }
                println!(
                    "dataset \"{}\": {} files and {} snapshots checked, {} damaged",
                    r.dataset, r.files, r.snapshots, r.damaged
                );
            }
            if damaged == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(EXIT_FAILURE)
            }
        }
        Err(message) => {
            eprintln!("nerofs-server: {message}");
            ExitCode::from(EXIT_FAILURE)
        }
    }
}

/// One JSON object. That something is damaged is an answer, not a failure.
fn check_packs(dir: &Path) -> Result<(), String> {
    harden_process();
    let report = verify_packs(dir, std::io::stdin().lock())
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let line =
        serde_json::to_string(&report).map_err(|e| format!("cannot write the answer: {e}"))?;
    writeln!(std::io::stdout(), "{line}").map_err(|e| format!("cannot write the answer: {e}"))
}

fn key_copy(path: &Path, command: KeyCopyCommand) -> Result<(), String> {
    let config = load_config(path)?;
    init_logging(&config.log)?;
    harden_process();
    let print = |report: &KeyCopyReport| -> Result<(), String> {
        let line = serde_json::to_string(report);
        println!(
            "{}",
            line.map_err(|e| format!("cannot write the answer: {e}"))?
        );
        Ok(())
    };
    let text = |e: Error| match e.kind() {
        ErrorKind::Unavailable if e.message().contains("already in use") => {
            format!("{e}. Stop the server first: sudo systemctl stop nerofs")
        }
        _ => e.to_string(),
    };
    match command {
        KeyCopyCommand::Prepare { holder, take_over } => {
            let dir = prepare_key_copies(&config, holder.as_deref(), take_over).map_err(text)?;
            println!(
                "{}: ready. The server writes the first copy when it starts. Then try the root key that you keep elsewhere, \
                 with nerofs-server key-copy check (docs/OPERATIONS.md, section 6.2)",
                dir.display()
            );
        }
        KeyCopyCommand::Save { dataset } => {
            print(&save_key_copy(&config, &dataset).map_err(text)?)?;
        }
        KeyCopyCommand::Check { holder, key } => {
            for name in check_root_key(&config, holder.as_deref(), &key).map_err(text)? {
                println!("dataset \"{name}\": this root key opens the copy of its keys");
            }
            println!(
                "This proves something only if the file came from the place where you keep it, away from this machine. \
                 `nerofs status` shows it within a day."
            );
        }
        KeyCopyCommand::GiveUp { dataset, id } => {
            give_up_key_copies(&config, &dataset, &id).map_err(text)?;
            println!(
                "dataset \"{dataset}\": its keys have no copy from now on, and old wrapping keys are destroyed without one. \
                 A backup of it opens only with a key copy that you still have: if there is none, all backups made until \
                 now are lost. A key copy that turns up again still opens them, also what was erased since: destroy its disk. \
                 For new copies, prepare a place again: docs/OPERATIONS.md, section 6.2"
            );
        }
        KeyCopyCommand::Restore {
            dataset,
            from,
            accept_older_keys,
        } => {
            let done = restore_keys(&config, &dataset, from.as_deref(), accept_older_keys);
            print(&done.map_err(text)?)?;
        }
    }
    Ok(())
}

fn switch_profile(path: &Path, dataset: &str, to: ProfileConfig) -> Result<(), String> {
    let config = load_config(path)?;
    init_logging(&config.log)?;
    let cfg = config
        .datasets
        .iter()
        .find(|d| d.name == dataset)
        .ok_or_else(|| format!("{}: no dataset \"{dataset}\"", path.display()))?;
    harden_process();
    let run = || -> nerofs_core::Result<()> {
        let backend: Arc<dyn IoBackend> =
            Arc::new(BlockingPool::new(BlockingPoolConfig::default())?);
        let services = StorageServices::open_offline(&config, cfg)?;
        let open = OpenDataset::open_offline(cfg, &backend, &services, MAX_DIRTY_FILES)?;
        let switched = open.switch_profile(semantic_profile(to));
        let closed = open.close();
        switched.and(closed)
    };
    run().map_err(|e| e.to_string())
}

/// What waits for the disk of the key copies, for the server that started this.
fn worker() -> ExitCode {
    let _ = init_logging(&LogConfig::default());
    harden_process();
    // Not through the buffer of the standard library, which nobody wipes.
    let input = std::os::fd::AsFd::as_fd(&std::io::stdin()).try_clone_to_owned();
    let done = input
        .map_err(Error::from)
        .and_then(|input| run_worker(File::from(input), std::io::stdout().lock()));
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nerofs-server: {e}");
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
    use_worker_processes();
    match command {
        Command::Worker => worker(),
        Command::Version => {
            println!("nerofs-server {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Command::Help => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Command::Serve(path) => serve(&path),
        Command::Check(path) => check(&path),
        Command::Keygen(path) => keygen(&path),
        Command::SwitchProfile {
            config,
            dataset,
            to,
        } => match switch_profile(&config, &dataset, to) {
            Ok(()) => {
                println!(
                    "dataset \"{dataset}\" switched; now set its profile in {} before the next start",
                    config.display()
                );
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("nerofs-server: {message}");
                ExitCode::from(EXIT_FAILURE)
            }
        },
        Command::VerifyCopy(path) => verify_copy(&path),
        Command::VerifyPacks(dir) => match check_packs(&dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("nerofs-server: {message}");
                ExitCode::from(EXIT_FAILURE)
            }
        },
        Command::KeyCopy(config, command) => match key_copy(&config, command) {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("nerofs-server: {message}");
                ExitCode::from(EXIT_FAILURE)
            }
        },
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
    fn no_arguments_is_a_usage_error() {
        assert!(invalid(&[]).contains("no command"));
    }

    #[test]
    fn version_and_help_flags() {
        assert_eq!(parse(args(&["-V"])), Command::Version);
        assert_eq!(parse(args(&["--version"])), Command::Version);
        assert_eq!(parse(args(&["-h"])), Command::Help);
        assert_eq!(parse(args(&["--help"])), Command::Help);
    }

    #[test]
    fn serve_and_check() {
        assert_eq!(
            parse(args(&["serve", "--config", "/etc/nerofs/nerofs.toml"])),
            Command::Serve(PathBuf::from("/etc/nerofs/nerofs.toml"))
        );
        assert_eq!(
            parse(args(&["check", "--config", "a.toml"])),
            Command::Check(PathBuf::from("a.toml"))
        );
        assert_eq!(
            parse(args(&["verify-copy", "--config", "a.toml"])),
            Command::VerifyCopy(PathBuf::from("a.toml"))
        );
        assert_eq!(
            parse(args(&["verify-packs", "--dir", "/b"])),
            Command::VerifyPacks(PathBuf::from("/b"))
        );
        assert!(invalid(&["verify-packs", "--dir"]).contains("--dir"));
        assert!(invalid(&["verify-packs", "--dir", "/b", "x"]).contains("--dir"));
    }

    #[test]
    fn key_copy_commands() {
        use super::{KeyCopyCommand, RootKeySource};
        let command = |list: &[&str]| match parse(args(list)) {
            Command::KeyCopy(config, command) if config.as_os_str() == "c" => Some(command),
            _ => None,
        };
        let prepare = |take_over| {
            Some(KeyCopyCommand::Prepare {
                holder: None,
                take_over,
            })
        };
        assert_eq!(
            command(&["key-copy", "prepare", "--config", "c"]),
            prepare(false)
        );
        assert_eq!(
            command(&["key-copy", "prepare", "--take-over", "--config", "c"]),
            prepare(true)
        );
        assert_eq!(
            command(&["key-copy", "check", "--config", "c", "--kek", "-"]),
            Some(KeyCopyCommand::Check {
                holder: None,
                key: RootKeySource::Stdin
            })
        );
        for (list, why) in [
            (&["key-copy"][..], "needs prepare"),
            (&["key-copy", "delete", "--config", "c"], "unknown command"),
            (&["key-copy", "save", "--config", "c"], "requires --dataset"),
            (&["key-copy", "save", "--dataset"], "requires a value"),
            (&["key-copy", "save", "--take-over"], "unknown argument"),
            (
                &["key-copy", "save", "--dataset", "a", "--dataset", "b"],
                "twice",
            ),
            (
                &["key-copy", "give-up", "--config", "c", "--dataset", "a"],
                "requires --id",
            ),
        ] {
            assert!(invalid(list).contains(why), "{list:?}: {}", invalid(list));
        }
    }

    #[test]
    fn usage_errors() {
        assert_eq!(invalid(&["--serve"]), "unknown argument: --serve");
        assert_eq!(invalid(&["--version", "x"]), "unexpected argument: x");
        assert_eq!(invalid(&["serve", "--config"]), "--config requires a path");
        assert_eq!(invalid(&["check", "--config"]), "--config requires a path");
        assert_eq!(invalid(&["serve"]), "serve requires --config <PATH>");
        assert_eq!(invalid(&["check"]), "check requires --config <PATH>");
        assert_eq!(
            invalid(&["verify-copy"]),
            "verify-copy requires --config <PATH>"
        );
        assert_eq!(invalid(&["check", "a.toml"]), "unknown argument: a.toml");
        assert_eq!(invalid(&["serve", "a.toml"]), "unknown argument: a.toml");
        assert_eq!(
            invalid(&["serve", "--config", "a", "b"]),
            "unexpected argument: b"
        );
        assert_eq!(
            invalid(&["check", "--config", "a", "b"]),
            "unexpected argument: b"
        );
        // A bare --config must not start a network service.
        assert!(invalid(&["--config", "a.toml"]).contains("serve --config"));
        assert!(invalid(&["--config"]).contains("serve --config"));
    }
}
