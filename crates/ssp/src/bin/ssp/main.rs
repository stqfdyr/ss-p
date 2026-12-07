//! `ssp` command line.
#![forbid(unsafe_code)]

mod cli;
mod commands;
mod config;
mod doctor;
mod files;
mod live;
mod out;
mod probe;
mod share;

use std::{fmt::Write as _, path::Path, process::ExitCode};

use base64::Engine as _;
use clap::{FromArgMatches as _, error::ErrorKind};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use ss2022::Method;
use ssp::{
    Listeners, Reloader,
    config::{Config, ConfigError},
    control::{IpFamily, Request},
    logging,
    trace::{self, Trace, TraceArgs},
};
use ssp_route::Network;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tracing::{Level, info, warn};

use crate::{
    cli::{
        Cli, Command, ConnsAction, ControlArgs, DnsCommand, GenerateCommand, LogCommand,
        RouteCommand, RuleSetCommand,
    },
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
        Err(e) => Failure::Usage(e.render().to_string()),
    };
    out.fail(&failure)
}

fn dispatch(out: Out, command: Command) -> Result<(), Failure> {
    match command {
        Command::Run(args) => run(&args.config),
        Command::Check(args) => check(out, &args.config),
        Command::Format { config, write } => files::format(out, &config.config, write),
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
                return Err(Failure::Usage(
                    "the listing filters do not apply to `ssp conns close`: close by ID, or by --peer after close".to_owned(),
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
        Command::Log(LogCommand::Level { control, level }) => {
            live::log_level(out, &control, level.as_deref())
        }
        Command::Route(RouteCommand::Trace {
            control,
            live,
            udp,
            source,
            sniff,
            target,
        }) => route_trace(
            out,
            &control,
            live,
            TraceArgs {
                network: if udp { Network::Udp } else { Network::Tcp },
                source,
                sniff,
                target,
            },
        ),
        Command::RuleSet(RuleSetCommand::Status(control)) => live::rule_sets(out, &control),
        Command::RuleSet(RuleSetCommand::Update { control, tags }) => {
            live::update_rule_sets(out, &control, tags)
        }
        Command::RuleSet(RuleSetCommand::Compile { output, source }) => {
            files::compile(out, &source, output)
        }
        Command::RuleSet(RuleSetCommand::Decompile { output, binary }) => {
            files::decompile(out, &binary, output)
        }
        Command::RuleSet(RuleSetCommand::Match {
            format,
            rule_set,
            target,
        }) => files::rule_set_match(out, &rule_set, &target, format),
        Command::Generate(GenerateCommand::Psk { method }) => generate_psk(out, &method),
        Command::Version => {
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
                |v| match v.commit {
                    Some(commit) => format!("ssp {} ({commit})\n", v.version),
                    None => format!("ssp {}\n", v.version),
                },
            )
        }
        Command::Commands => out.emit(&commands::commands(), commands::text),
    }
}

fn load(path: &Path) -> Result<Config, Failure> {
    Config::load(path).map_err(|e| config_error(path, &e))
}

/// A configuration error; the hint only when the file itself is missing,
/// not one it names.
pub(crate) fn config_error(config: &Path, e: &ConfigError) -> Failure {
    let hint = match &e {
        ConfigError::Read { path, source } if *path == config.display().to_string() => {
            config_hint(source)
        }
        _ => "",
    };
    Failure::Failed(format!("{e}{hint}"))
}

/// A hint for a configuration file that cannot be read: the default path is
/// often not the one meant.
pub(crate) fn config_hint(e: &std::io::Error) -> &'static str {
    if e.kind() == std::io::ErrorKind::NotFound {
        " (the configuration file is -c, else $SSP_CONFIG, else /etc/ssp/config.toml)"
    } else {
        ""
    }
}

/// `ssp check`: runs as `ExecStartPre`, whose output goes to the journal.
fn check(out: Out, path: &Path) -> Result<(), Failure> {
    #[derive(Serialize)]
    struct Checked<'a> {
        warnings: &'a [String],
    }
    let config = load(path)?;
    out.emit(
        &Checked {
            warnings: &config.route.warnings,
        },
        |c| {
            let prefix = logging::line_prefix(std::io::stdout(), Level::WARN);
            let mut text = String::new();
            for warning in c.warnings {
                let _ = writeln!(text, "{prefix}warning: {warning}");
            }
            text + "ok\n"
        },
    )
}

/// `ssp route trace`: offline, with the configuration and rule-sets on
/// disk, or inside the running server.
fn route_trace(
    out: Out,
    control: &ControlArgs,
    live: bool,
    args: TraceArgs,
) -> Result<(), Failure> {
    #[derive(Serialize)]
    struct Traced {
        warnings: Vec<String>,
        #[serde(flatten)]
        trace: Trace,
    }
    #[derive(Serialize)]
    struct Warned<'a> {
        warnings: &'a [String],
    }
    let (warnings, trace) = if live {
        let request = Request::Trace {
            udp: args.network == Network::Udp,
            source: args.source,
            sniff: args.sniff,
            target: args.target,
        };
        (Vec::new(), live::trace(control, &request)?)
    } else {
        if control.socket.is_some() {
            return Err(Failure::Usage(
                "--socket asks the running server: add --live".to_owned(),
            ));
        }
        let mut config = load(&control.config)?;
        let warnings = std::mem::take(&mut config.route.warnings);
        // Before the trace, which may fail: the warnings may say why.
        if !out.json {
            for warning in &warnings {
                out::print(&format!("warning: {warning}\n"));
            }
        }
        let warned = |e: String| {
            Failure::Failed(e).with(detail(&Warned {
                warnings: &warnings,
            }))
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| warned(format!("runtime: {e}")))?;
        let trace = tokio::task::LocalSet::new()
            .block_on(&runtime, trace::trace(config, &args))
            .map_err(warned)?;
        (warnings, trace)
    };
    out.emit(&Traced { warnings, trace }, |t| t.trace.to_string())
}

/// The fields of `value`, to go with an error; empty if it is not an object.
pub(crate) fn detail<T: Serialize>(value: &T) -> serde_json::Map<String, serde_json::Value> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::Object(fields)) => fields,
        _ => serde_json::Map::new(),
    }
}

fn generate_psk(out: Out, method: &str) -> Result<(), Failure> {
    #[derive(Serialize)]
    struct Generated<'a> {
        method: &'a str,
        psk: String,
    }
    let parsed = Method::from_name(method).ok_or_else(|| format!("unknown method {method:?}"))?;
    let mut key = [0u8; 32];
    let key = &mut key[..parsed.key_len()];
    SystemRandom::new()
        .fill(key)
        .map_err(|_| "system random number generator failed")?;
    out.emit(
        &Generated {
            method,
            psk: base64::engine::general_purpose::STANDARD.encode(key),
        },
        |g| format!("{}\n", g.psk),
    )
}

fn run(path: &Path) -> Result<(), Failure> {
    let config = load(path)?;
    logging::init(&config.log);
    for warning in &config.route.warnings {
        warn!("{warning}");
    }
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
    served.map_err(|e| Failure::Failed(e.to_string()))?;
    info!("stopped");
    Ok(())
}

/// Reloads the configuration file on each SIGHUP; the server logs the outcome.
async fn on_hangup(mut hup: Signal, reloader: Reloader) {
    while hup.recv().await.is_some() {
        info!("SIGHUP: reloading");
        let _ = reloader.reload_from_disk().await;
    }
}
