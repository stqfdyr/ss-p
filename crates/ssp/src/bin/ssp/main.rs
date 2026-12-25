//! `ssp` command line.
#![forbid(unsafe_code)]

mod cli;
mod commands;
mod config;
mod doctor;
mod files;
mod live;
mod logs;
mod out;
mod probe;
#[cfg(test)]
#[path = "../../scratch.rs"]
mod scratch;
mod share;

use std::{fmt::Write as _, path::Path, process::ExitCode};

use base64::Engine as _;
use clap::{FromArgMatches as _, error::ErrorKind};
use serde::Serialize;
use ss2022::Method;
use ssp::{Listeners, Reloader, config::Config, logging, proto::IpFamily, random};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tracing::{info, warn};

use crate::{
    cli::{Cli, Command, ConnsAction, DnsCommand, GenerateCommand},
    out::{Failure, Out},
};

fn main() -> ExitCode {
    // Known before parsing, so a usage error is reported as JSON too.
    let out = Out {
        json: std::env::args_os()
            .skip(1)
            .take_while(|a| a != "--")
            .any(|a| a == "--json"),
    };
    let failure = match cli::command()
        .try_get_matches()
        .and_then(|matches| Cli::from_arg_matches(&matches))
    {
        Ok(cli) => match dispatch(Out { json: cli.json }, cli.command) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(failure) => failure,
        },
        Err(e) if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) => {
            out::print(&e.to_string());
            return ExitCode::SUCCESS;
        }
        Err(e) => Failure::usage(e.render().to_string()),
    };
    out.fail(failure)
}

fn dispatch(out: Out, command: Command) -> Result<(), Failure> {
    match command {
        Command::Run(args) => run(&args.config),
        Command::Check(args) => check(out, &args.config),
        Command::Config(command) => config::dispatch(out, command),
        Command::Probe(args) => probe::command(out, args),
        Command::Doctor { config, no_probe } => doctor::doctor(out, &config.config, !no_probe),
        Command::Share(args) => share::share(out, args),
        Command::Reload(control) => live::reload(out, &control),
        Command::Status(control) => live::status(out, &control),
        Command::Conns {
            control,
            filter,
            action: None,
        } => live::conns(out, &control, &filter),
        Command::Conns {
            control,
            filter,
            action: Some(ConnsAction::Close { ids, peer }),
        } => {
            // clap takes them before the subcommand; close would ignore them.
            if filter.is_set() {
                return Err(Failure::usage(
                    "the listing filters do not apply to `ssp conns close`: close by ID, or by --peer after close",
                ));
            }
            live::close(out, &control, ids, peer)
        }
        Command::Dns(DnsCommand::Lookup {
            control,
            ipv4,
            ipv6,
            name,
        }) => {
            let family = match (ipv4, ipv6) {
                (true, _) => Some(IpFamily::Ipv4),
                (_, true) => Some(IpFamily::Ipv6),
                _ => None,
            };
            live::dns_lookup(out, &control, name, family)
        }
        Command::Dns(DnsCommand::Flush(control)) => live::dns_flush(out, &control),
        Command::Log(command) => logs::dispatch(out, command),
        Command::Generate(GenerateCommand::Psk { method }) => generate_psk(out, method),
        Command::Version => version(out),
        Command::Commands => out.emit(&commands::commands(), commands::text),
    }
}

fn version(out: Out) -> Result<(), Failure> {
    #[derive(Serialize)]
    struct Version {
        version: &'static str,
        commit: Option<&'static str>,
    }
    out.emit(
        &Version {
            version: env!("CARGO_PKG_VERSION"),
            commit: option_env!("SSP_COMMIT"),
        },
        |v, text| match v.commit {
            Some(commit) => writeln!(text, "ssp {} ({commit})", v.version),
            None => writeln!(text, "ssp {}", v.version),
        },
    )
}

/// `ssp check`: runs as `ExecStartPre`, whose output goes to the journal.
fn check(out: Out, path: &Path) -> Result<(), Failure> {
    #[derive(Serialize)]
    struct Checked {
        warnings: Vec<String>,
    }
    let warnings = Vec::from_iter(config::control_taken(&config::load(path)?));
    out.emit(&Checked { warnings }, |checked, text| {
        let prefix = logging::warning_prefix();
        for warning in &checked.warnings {
            writeln!(text, "{prefix}warning: {warning}")?;
        }
        writeln!(text, "ok")
    })
}

fn generate_psk(out: Out, method: Method) -> Result<(), Failure> {
    #[derive(Serialize)]
    struct Generated {
        method: &'static str,
        psk: String,
    }
    let mut key = [0u8; 32];
    let key = &mut key[..method.key_len()];
    random::fill(key).map_err(|e| e.to_string())?;
    out.emit(
        &Generated {
            method: method.name(),
            psk: base64::engine::general_purpose::STANDARD.encode(key),
        },
        |g, text| writeln!(text, "{}", g.psk),
    )
}

fn run(path: &Path) -> Result<(), Failure> {
    let config = config::load(path)?;
    logging::init(&config.log);
    raise_open_files_limit(&config);
    let listeners = Listeners::bind(&config).map_err(|e| e.to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    let local = tokio::task::LocalSet::new();
    let (reloader, reloads) = ssp::reloader();
    let served = local.block_on(&runtime, async {
        let mut term = signal(SignalKind::terminate())?;
        let mut int = signal(SignalKind::interrupt())?;
        // Installed before serving starts: SIGHUP would otherwise kill.
        let hup = signal(SignalKind::hangup())?;
        tokio::task::spawn_local(on_hangup(hup, reloader));
        let shutdown = async {
            tokio::select! {
                _ = term.recv() => info!("SIGTERM"),
                _ = int.recv() => info!("SIGINT"),
            }
        };
        listeners.serve(config, reloads, shutdown).await
    });
    // Connections still open after the grace period end here and log their
    // records, which come before the last line.
    drop(local);
    served.map_err(|e| Failure::failed(e.to_string()))?;
    info!("stopped");
    Ok(())
}

/// Makes room for as many descriptors as `[limits]` allows: two per TCP
/// connection, its client's and its destination's, and one per UDP session.
/// Were they to run out first, unauthenticated connections would never be
/// evicted and could lock users out.
fn raise_open_files_limit(config: &Config) {
    let limits = &config.limits;
    let udp = if config.udp.enabled {
        limits.max_udp_sessions
    } else {
        0
    };
    let needed = limits.max_connections.saturating_mul(2).saturating_add(udp);
    match ssp_net::raise_open_files_limit() {
        Ok(limit) if usize::try_from(limit).is_ok_and(|limit| limit < needed) => warn!(
            limit,
            needed, "the hard limit on open files is too low for the configured [limits]"
        ),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "raising the limit on open files"),
    }
}

/// Reloads the configuration file on each SIGHUP; the server logs the outcome.
async fn on_hangup(mut hup: Signal, reloader: Reloader) {
    while hup.recv().await.is_some() {
        info!("SIGHUP: reloading");
        let _ = reloader.reload().await;
    }
}
