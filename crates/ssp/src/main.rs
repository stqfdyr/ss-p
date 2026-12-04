//! `ssp` command line.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
};

use base64::Engine as _;
use lexopt::ValueExt as _;
use ring::rand::{SecureRandom, SystemRandom};
use ss2022::Method;
use ssp::{
    Listeners, Reloader,
    config::{Config, ConfigError},
    control, logging,
    trace::{self, TraceArgs},
};
use ssp_route::Network;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tracing::{error, info, warn};

const HELP: &str = "\
ssp: Shadowsocks 2022 server

Usage:
  ssp run -c <config.toml>      serve; SIGHUP reloads the configuration
  ssp check -c <config.toml>    validate a configuration
  ssp reload -c <config.toml>   reload a running server (or -s <socket>)
  ssp status -c <config.toml>   counters of a running server (or -s <socket>)
  ssp conns -c <config.toml>    open connections and UDP sessions (or -s <socket>)
  ssp conns close <id> -c <config.toml>
  ssp route trace -c <config.toml> [--udp] [--source ip:port]
        [--sniff tls|http|quic[:domain]] <ip:port|domain:port>
                                the rules a destination goes through
  ssp generate psk [METHOD]     print a random PSK (default 2022-blake3-aes-128-gcm)
  ssp version
";

fn main() -> ExitCode {
    match dispatch() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ssp: {e}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch() -> Result<(), String> {
    let mut parser = lexopt::Parser::from_env();
    let command = match parser.next().map_err(|e| e.to_string())? {
        Some(lexopt::Arg::Value(v)) => v.string().map_err(|e| e.to_string())?,
        Some(lexopt::Arg::Short('h') | lexopt::Arg::Long("help")) | None => {
            print!("{HELP}");
            return Ok(());
        }
        Some(other) => return Err(other.unexpected().to_string()),
    };
    match command.as_str() {
        "run" => run(&config_path(&mut parser)?),
        "check" => {
            let config = Config::load(&config_path(&mut parser)?).map_err(|e| e.to_string())?;
            for warning in &config.route.warnings {
                println!("warning: {warning}");
            }
            println!("ok");
            Ok(())
        }
        "reload" | "status" | "conns" => {
            let (socket, args) = control_args(&mut parser)?;
            let request = match (command.as_str(), args.as_slice()) {
                ("conns", [close, id]) if close == "close" => format!("close {id}"),
                (command, []) => command.to_owned(),
                _ => return Err(format!("unexpected arguments\n\n{HELP}")),
            };
            let reply = control::request(&socket, &request)?;
            match command.as_str() {
                "reload" => println!("reloaded"),
                _ if request.starts_with("close") => println!("closed"),
                _ => print!("{reply}"),
            }
            Ok(())
        }
        "route" => route(&mut parser),
        "generate" => generate(&mut parser),
        "version" => {
            println!("ssp {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "help" => {
            print!("{HELP}");
            Ok(())
        }
        other => Err(format!("unknown command {other:?}\n\n{HELP}")),
    }
}

fn config_path(parser: &mut lexopt::Parser) -> Result<PathBuf, String> {
    let mut path = None;
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            lexopt::Arg::Short('c') | lexopt::Arg::Long("config") => {
                path = Some(PathBuf::from(parser.value().map_err(|e| e.to_string())?));
            }
            other => return Err(other.unexpected().to_string()),
        }
    }
    path.ok_or_else(|| "missing -c <config.toml>".to_owned())
}

/// `ssp route trace`: offline, with the rule-sets on disk.
fn route(parser: &mut lexopt::Parser) -> Result<(), String> {
    let usage = || {
        "usage: ssp route trace -c <config.toml> [--udp] [--source ip:port] [--sniff tls|http|quic[:domain]] <target>".to_owned()
    };
    match parser.next().map_err(|e| e.to_string())? {
        Some(lexopt::Arg::Value(v)) if v == "trace" => {}
        _ => return Err(usage()),
    }
    let mut config = None;
    let mut args = TraceArgs {
        network: Network::Tcp,
        source: None,
        sniff: None,
        target: String::new(),
    };
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            lexopt::Arg::Short('c') | lexopt::Arg::Long("config") => {
                config = Some(PathBuf::from(parser.value().map_err(|e| e.to_string())?));
            }
            lexopt::Arg::Long("udp") => args.network = Network::Udp,
            lexopt::Arg::Long("source") => {
                let value = parser
                    .value()
                    .map_err(|e| e.to_string())?
                    .string()
                    .map_err(|e| e.to_string())?;
                args.source = Some(
                    value
                        .parse()
                        .map_err(|_| format!("--source {value:?}: use ip:port"))?,
                );
            }
            lexopt::Arg::Long("sniff") => {
                args.sniff = Some(
                    parser
                        .value()
                        .map_err(|e| e.to_string())?
                        .string()
                        .map_err(|e| e.to_string())?,
                );
            }
            lexopt::Arg::Value(v) if args.target.is_empty() => {
                args.target = v.string().map_err(|e| e.to_string())?;
            }
            other => return Err(other.unexpected().to_string()),
        }
    }
    let (Some(config), false) = (config, args.target.is_empty()) else {
        return Err(usage());
    };
    let config = Config::load(&config).map_err(|e| e.to_string())?;
    for warning in &config.route.warnings {
        println!("warning: {warning}");
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    let out = tokio::task::LocalSet::new().block_on(&runtime, trace::trace(config, &args))?;
    print!("{out}");
    Ok(())
}

/// The control socket, given with -s or named by the config given with -c,
/// and the positional arguments.
fn control_args(parser: &mut lexopt::Parser) -> Result<(PathBuf, Vec<String>), String> {
    let mut socket = None;
    let mut config = None;
    let mut args = Vec::new();
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            lexopt::Arg::Value(v) => args.push(v.string().map_err(|e| e.to_string())?),
            lexopt::Arg::Short('s') | lexopt::Arg::Long("socket") => {
                socket = Some(PathBuf::from(parser.value().map_err(|e| e.to_string())?));
            }
            lexopt::Arg::Short('c') | lexopt::Arg::Long("config") => {
                config = Some(PathBuf::from(parser.value().map_err(|e| e.to_string())?));
            }
            other => return Err(other.unexpected().to_string()),
        }
    }
    let socket = match (socket, config) {
        (Some(socket), None) => socket,
        (None, Some(config)) => {
            Config::control_socket(&config).map_err(|e: ConfigError| e.to_string())?
        }
        _ => return Err("give one of -c <config.toml> and -s <socket>".to_owned()),
    };
    Ok((socket, args))
}

fn generate(parser: &mut lexopt::Parser) -> Result<(), String> {
    let mut what = None;
    let mut method = Method::Aes128Gcm;
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            lexopt::Arg::Value(v) if what.is_none() => {
                what = Some(v.string().map_err(|e| e.to_string())?);
            }
            lexopt::Arg::Value(v) => {
                let name = v.string().map_err(|e| e.to_string())?;
                method =
                    Method::from_name(&name).ok_or_else(|| format!("unknown method {name:?}"))?;
            }
            other => return Err(other.unexpected().to_string()),
        }
    }
    if what.as_deref() != Some("psk") {
        return Err("usage: ssp generate psk [METHOD]".to_owned());
    }
    let mut key = [0u8; 32];
    let key = &mut key[..method.key_len()];
    SystemRandom::new()
        .fill(key)
        .map_err(|_| "system random number generator failed".to_owned())?;
    println!("{}", base64::engine::general_purpose::STANDARD.encode(key));
    Ok(())
}

fn run(path: &Path) -> Result<(), String> {
    let config = Config::load(path).map_err(|e| e.to_string())?;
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
        .map_err(|e| {
            error!(error = %e, "server failed");
            e.to_string()
        })
}

/// Reloads the configuration file on each SIGHUP; the server logs the outcome.
async fn on_hangup(mut hup: Signal, reloader: Reloader) {
    while hup.recv().await.is_some() {
        info!("SIGHUP: reloading");
        let _ = reloader.reload_from_disk().await;
    }
}
