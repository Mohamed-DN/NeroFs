// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `nerofs-console`: the owner's web page (ADR-0022).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use nerofs_console::auth::{self, Door};
use nerofs_console::config::Config;
use nerofs_console::iam::{Iam, Pace};
use nerofs_console::model::Role;
use nerofs_console::source::Source;
use nerofs_console::store::{self, Store};
use nerofs_console::tls;
use nerofs_console::web::{Site, open_public, serve, serve_public};
use tokio::signal::unix::{SignalKind, signal};

const USAGE: &str = "\
nerofs-console [--config FILE] COMMAND

  serve                                      show the page
  invite --role owner|viewer --name NAME     let somebody in, also an owner who lost their password
  invite --role person --uid UID --name NAME the same, for their own space only
  ask-code                                   ask every owner for the code again after the shared sign-in;
                                             stop the page first
  fingerprint                                the certificate, to compare at the first visit

FILE is /etc/nerofs/console.toml unless given. Run it as the user that runs the page:
  sudo -u nerofs-console nerofs-console invite --role owner --name NAME
";

/// How often the page looks at the server by itself, for the history.
const LOOK: Duration = Duration::from_secs(600);

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    match run(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nerofs-console: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(mut args: Vec<String>) -> Result<(), String> {
    let config = option(&mut args, "--config")?
        .map_or_else(|| PathBuf::from("/etc/nerofs/console.toml"), PathBuf::from);
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{USAGE}");
        return Ok(());
    }
    match args.remove(0).as_str() {
        "serve" if args.is_empty() => start(Config::load(&config)?),
        "invite" => invite(&Config::load(&config)?, args),
        "ask-code" if args.is_empty() => ask_code(&Config::load(&config)?),
        "fingerprint" if args.is_empty() => {
            let config = Config::load(&config)?;
            private(&config.state_dir)?;
            println!(
                "{}",
                tls::certificate_fingerprint(&config).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        _ => Err(format!("this is not a command\n\n{USAGE}")),
    }
}

/// Takes `name VALUE` out of `args`.
fn option(args: &mut Vec<String>, name: &str) -> Result<Option<String>, String> {
    let Some(at) = args.iter().position(|a| a == name) else {
        return Ok(None);
    };
    if at + 1 >= args.len() {
        return Err(format!("{name} needs a value"));
    }
    args.remove(at);
    Ok(Some(args.remove(at)))
}

/// Root must not write in a directory of a user with fewer rights, and what it left there the page could
/// not read.
fn private(dir: &Path) -> Result<(), String> {
    store::check_dir(dir).map_err(|e| format!("{e}\n\n{USAGE}"))
}

/// For a copy of the directory that was put back: what stood in it may have been turned off since.
fn ask_code(config: &Config) -> Result<(), String> {
    private(&config.state_dir)?;
    let mut store = Store::open(&config.state_dir).map_err(|e| e.to_string())?;
    let now = jiff::Timestamp::now().as_second();
    let all = store.ask_code(now).map_err(|e| format!("{e:?}"))?;
    println!("Turned off for {all} owners. From now on all of them need the code.");
    Ok(())
}

fn invite(config: &Config, mut args: Vec<String>) -> Result<(), String> {
    let role = match option(&mut args, "--role")?.as_deref() {
        Some("owner") => Role::Owner,
        Some("viewer") => Role::Viewer,
        Some("person") => Role::Person,
        _ => return Err("--role is owner, viewer or person".to_owned()),
    };
    let name = option(&mut args, "--name")?.ok_or("--name is missing")?;
    let uid = option(&mut args, "--uid")?
        .map(|u| u.parse().map_err(|_| "--uid is the number of a user"))
        .transpose()?;
    if !args.is_empty() {
        return Err(format!("too many words\n\n{USAGE}"));
    }
    private(&config.state_dir)?;
    let now = jiff::Timestamp::now().as_second();
    let (code, invitation) = auth::invitation(&name, role, uid, now)
        .map_err(|_| "the name must have 1 to 64 letters, and a person needs --uid".to_owned())?;
    store::leave_invitation(&config.state_dir, &invitation).map_err(|e| e.to_string())?;
    let host = config.hosts.first().map_or("", String::as_str);
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    println!(
        "{code}\n\nOpen https://{host}:{}/welcome and type this code. It works once, for 24 hours.",
        config.listen.port()
    );
    Ok(())
}

#[tokio::main]
async fn start(config: Config) -> Result<(), String> {
    let text = |e: std::io::Error| e.to_string();
    private(&config.state_dir)?;
    let door = Door::open(&config.state_dir).map_err(text)?;
    let server = rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned();
    let source = Source::open(
        &config.server,
        server,
        config.names.clone(),
        config.zone.clone(),
        &config.state_dir,
    )
    .map_err(text)?;
    let tls = tls::server_config(&config).map_err(text)?;
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .map_err(|e| format!("{}: {e}", config.listen))?;
    let public = match &config.public {
        Some(p) => Some((open_public(&p.socket).map_err(text)?, p.host.clone())),
        None => None,
    };
    let login = config.login.clone();
    let iam = login.map(|login| Iam::open(login, &config.state_dir, Pace::USUAL));
    let mut site = Site::new(config, door, source);
    if let Some(iam) = iam {
        site = site.with_login(iam);
    }
    let site = Arc::new(site);
    if let Some((socket, host)) = public {
        tracing::info!("open to the internet as https://{host}, for the tunnel");
        tokio::spawn(serve_public(Arc::clone(&site), socket));
    }
    let looking = Arc::clone(&site);
    tokio::spawn(async move {
        let mut clock = tokio::time::interval(LOOK);
        loop {
            clock.tick().await;
            looking.source().remember().await;
        }
    });
    let mut term = signal(SignalKind::terminate()).map_err(text)?;
    let stop = async move {
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    };
    serve(site, listener, tls, stop).await.map_err(text)
}
