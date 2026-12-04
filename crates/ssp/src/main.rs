//! `ssp` command line.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::{path::PathBuf, process::ExitCode};

use base64::Engine as _;
use lexopt::ValueExt as _;
use ring::rand::{SecureRandom, SystemRandom};
use ss2022::Method;
use ssp::{
    Listeners,
    config::{Config, LogLevel},
};
use tokio::signal::unix::{SignalKind, signal};
use tracing::{error, info, warn};

const HELP: &str = "\
ssp: Shadowsocks 2022 server

Usage:
  ssp run -c <config.toml>      serve
  ssp check -c <config.toml>    validate a configuration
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

fn run(path: &std::path::Path) -> Result<(), String> {
    let config = Config::load(path).map_err(|e| e.to_string())?;
    init_logging(config.log.level);
    for warning in &config.route.warnings {
        warn!("{warning}");
    }
    let listeners = Listeners::bind(&config).map_err(|e| e.to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    let local = tokio::task::LocalSet::new();
    local
        .block_on(&runtime, async {
            let mut term = signal(SignalKind::terminate())?;
            let mut int = signal(SignalKind::interrupt())?;
            let shutdown = async {
                tokio::select! {
                    _ = term.recv() => info!("SIGTERM"),
                    _ = int.recv() => info!("SIGINT"),
                }
            };
            listeners.serve(config, shutdown).await
        })
        .map_err(|e| {
            error!(error = %e, "server failed");
            e.to_string()
        })
}

fn init_logging(level: LogLevel) {
    let level = match level {
        LogLevel::Error => tracing::Level::ERROR,
        LogLevel::Warn => tracing::Level::WARN,
        LogLevel::Info => tracing::Level::INFO,
        LogLevel::Debug => tracing::Level::DEBUG,
        LogLevel::Trace => tracing::Level::TRACE,
    };
    let builder = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        .with_writer(std::io::stderr);
    // journald stamps each line itself.
    if std::env::var_os("JOURNAL_STREAM").is_some() {
        builder.without_time().with_ansi(false).init();
    } else {
        builder.init();
    }
}
