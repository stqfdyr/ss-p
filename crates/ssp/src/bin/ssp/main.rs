//! `ssp` command line.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)]

mod cli;
mod commands;
mod files;
mod out;

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
    process::ExitCode,
};

use base64::Engine as _;
use clap::{FromArgMatches as _, error::ErrorKind};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use ss2022::Method;
use ssp::{
    Listeners, Reloader,
    config::{Config, ConfigError},
    control::{self, Closed, Conns, Request, Status},
    logging,
    trace::{self, Trace, TraceArgs},
};
use ssp_route::Network;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tracing::{Level, info, warn};

use crate::{
    cli::{Cli, Command, ConnsAction, ControlArgs, GenerateCommand, RouteCommand, RuleSetCommand},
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
            print!("{e}");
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
        Command::Reload(control) => {
            #[derive(Serialize)]
            struct Reloaded {
                reloaded: bool,
            }
            control::request::<()>(&socket(&control)?, &Request::Reload)?;
            out.emit(&Reloaded { reloaded: true }, |_| "reloaded\n".to_owned())
        }
        Command::Status(control) => {
            let status: Status = control::request(&socket(&control)?, &Request::Status)?;
            out.emit(&status, status_text)
        }
        Command::Conns { control, action } => conns(out, &control, action),
        Command::Route(RouteCommand::Trace {
            config,
            udp,
            source,
            sniff,
            target,
        }) => route_trace(
            out,
            &config.config,
            &TraceArgs {
                network: if udp { Network::Udp } else { Network::Tcp },
                source,
                sniff,
                target,
            },
        ),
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
            }
            out.emit(
                &Version {
                    version: env!("CARGO_PKG_VERSION"),
                },
                |v| format!("ssp {}\n", v.version),
            )
        }
        Command::Commands => out.emit(&commands::commands(), commands::text),
    }
}

/// The control socket: given with -s, or named by the configuration.
fn socket(args: &ControlArgs) -> Result<PathBuf, Failure> {
    match &args.socket {
        Some(socket) => Ok(socket.clone()),
        None => Config::control_socket(&args.config).map_err(|e| config_error(&args.config, &e)),
    }
}

fn load(path: &Path) -> Result<Config, Failure> {
    Config::load(path).map_err(|e| config_error(path, &e))
}

/// A configuration error; the hint only when the file itself is missing,
/// not one it names.
fn config_error(config: &Path, e: &ConfigError) -> Failure {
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

fn status_text(s: &Status) -> String {
    let join = |addrs: &[std::net::SocketAddr]| {
        addrs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut text = String::new();
    let _ = writeln!(text, "version {}", s.version);
    let _ = writeln!(text, "uptime {}s", s.uptime_secs);
    let _ = writeln!(text, "listen {}", join(&s.listen));
    let _ = writeln!(
        text,
        "tcp open={} accepted={} rejected: {}",
        s.tcp.open, s.tcp.accepted, s.tcp.rejected
    );
    let _ = writeln!(
        text,
        "udp sessions={} rejected: {}",
        s.udp.sessions, s.udp.rejected
    );
    let _ = writeln!(text, "bytes up={} down={}", s.bytes.up, s.bytes.down);
    let _ = writeln!(text, "salts {}", s.salts);
    let _ = writeln!(text, "dns {}", join(&s.dns));
    for set in &s.rule_sets {
        let _ = writeln!(text, "rule-set {} rules={}", set.tag, set.rules);
    }
    text
}

/// `ssp conns` and `ssp conns close`.
fn conns(out: Out, control: &ControlArgs, action: Option<ConnsAction>) -> Result<(), Failure> {
    let socket = socket(control)?;
    let Some(ConnsAction::Close { ids }) = action else {
        let conns: Conns = control::request(&socket, &Request::Conns)?;
        return out.emit(&conns, |c| {
            let mut text = String::new();
            for c in &c.conns {
                let _ = write!(
                    text,
                    "{} {} {} -> {} age={}s",
                    c.id,
                    c.transport,
                    c.peer,
                    c.target.as_deref().unwrap_or("-"),
                    c.age_secs
                );
                if let Some(idle) = c.idle_secs {
                    let _ = write!(text, " idle={idle}s");
                }
                let _ = write!(text, " up={} down={}", c.up, c.down);
                if let Some(session) = &c.session {
                    let _ = write!(text, " session={session}");
                }
                text.push('\n');
            }
            text
        });
    };
    let mut ids = ids;
    let mut seen = std::collections::HashSet::new();
    ids.retain(|id| seen.insert(*id));
    let list = |ids: &[u64]| {
        if ids.is_empty() {
            return "none".to_owned();
        }
        ids.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut closed = Closed {
        closed: Vec::new(),
        unknown: Vec::new(),
    };
    for (i, batch) in ids.chunks(control::MAX_CLOSE_IDS).enumerate() {
        let request = Request::Close {
            ids: batch.to_vec(),
        };
        match control::request::<Closed>(&socket, &request) {
            Ok(reply) => {
                closed.closed.extend(reply.closed);
                closed.unknown.extend(reply.unknown);
            }
            // Say what is known to be done, what may be, and what is not.
            Err(e) => {
                let start = i * control::MAX_CLOSE_IDS;
                let (unconfirmed, pending) = if e.may_have_run() {
                    (batch, &ids[start + batch.len()..])
                } else {
                    (&[][..], &ids[start..])
                };
                let mut done = String::new();
                if i > 0 {
                    let _ = write!(done, "; earlier batches closed {}", list(&closed.closed));
                    if !closed.unknown.is_empty() {
                        let _ = write!(done, " and found no connection {}", list(&closed.unknown));
                    }
                }
                if !unconfirmed.is_empty() {
                    let _ = write!(done, "; unconfirmed: {}", list(unconfirmed));
                }
                if !pending.is_empty() && pending.len() < ids.len() {
                    let _ = write!(done, "; not sent: {}", list(pending));
                }
                let mut fields = detail(&closed);
                fields.insert("unconfirmed".to_owned(), serde_json::json!(unconfirmed));
                fields.insert("pending".to_owned(), serde_json::json!(pending));
                return Err(Failure::from(e).and(&done).with(fields));
            }
        }
    }
    if !closed.unknown.is_empty() {
        let mut message = format!("no connection {}", list(&closed.unknown));
        if !closed.closed.is_empty() {
            let _ = write!(message, "; closed {}", list(&closed.closed));
        }
        return Err(Failure::Failed(message).with(detail(&closed)));
    }
    out.emit(&closed, |c| format!("closed {}\n", list(&c.closed)))
}

/// `ssp route trace`: offline, with the rule-sets on disk.
fn route_trace(out: Out, path: &Path, args: &TraceArgs) -> Result<(), Failure> {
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
    let mut config = load(path)?;
    let warnings = std::mem::take(&mut config.route.warnings);
    // Before the trace, which may fail: the warnings may say why.
    if !out.json {
        for warning in &warnings {
            println!("warning: {warning}");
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
        .block_on(&runtime, trace::trace(config, args))
        .map_err(warned)?;
    out.emit(&Traced { warnings, trace }, |t| t.trace.to_string())
}

/// The fields of `value`, to go with an error; empty if it is not an object.
fn detail<T: Serialize>(value: &T) -> serde_json::Map<String, serde_json::Value> {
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
    logging::init(config.log.level);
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
    local
        .block_on(&runtime, async {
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
        })
        .map_err(|e| Failure::Failed(e.to_string()))
}

/// Reloads the configuration file on each SIGHUP; the server logs the outcome.
async fn on_hangup(mut hup: Signal, reloader: Reloader) {
    while hup.recv().await.is_some() {
        info!("SIGHUP: reloading");
        let _ = reloader.reload_from_disk().await;
    }
}
