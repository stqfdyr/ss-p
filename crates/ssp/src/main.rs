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
    config::{Config, LogLevel},
    notify,
};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tracing::{error, info, level_filters::LevelFilter, warn};
use tracing_subscriber::{
    Registry, layer::SubscriberExt as _, reload, util::SubscriberInitExt as _,
};

type LogHandle = reload::Handle<LevelFilter, Registry>;

const HELP: &str = "\
ssp: Shadowsocks 2022 server

Usage:
  ssp run -c <config.toml>      serve; SIGHUP reloads the configuration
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

fn run(path: &Path) -> Result<(), String> {
    let config = Config::load(path).map_err(|e| e.to_string())?;
    let log = init_logging(config.log.level);
    let level = config.log.level;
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
            tokio::task::spawn_local(on_hangup(hup, path.to_owned(), reloader, log, level));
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

/// Reloads the configuration on each SIGHUP. A configuration that fails to
/// load or apply leaves the running one in place.
async fn on_hangup(
    mut hup: Signal,
    path: PathBuf,
    reloader: Reloader,
    log: LogHandle,
    mut level: LogLevel,
) {
    while hup.recv().await.is_some() {
        info!("SIGHUP: reloading {}", path.display());
        notify::reloading();
        match reload(&path, &reloader).await {
            Ok(new) if new != level => match log.reload(level_filter(new)) {
                Ok(()) => level = new,
                Err(e) => warn!(error = %e, "log level unchanged"),
            },
            Ok(_) => {}
            Err(e) => error!("reload failed, keeping the running configuration: {e}"),
        }
        notify::ready();
    }
}

/// Loads `path` off the runtime thread and applies it; returns its log level.
async fn reload(path: &Path, reloader: &Reloader) -> Result<LogLevel, String> {
    let owned = path.to_owned();
    let config = tokio::task::spawn_blocking(move || Config::load(&owned))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    for warning in &config.route.warnings {
        warn!("{warning}");
    }
    let level = config.log.level;
    reloader.reload(config).await?;
    Ok(level)
}

fn level_filter(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Error => LevelFilter::ERROR,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Debug => LevelFilter::DEBUG,
        LogLevel::Trace => LevelFilter::TRACE,
    }
}

fn init_logging(level: LogLevel) -> LogHandle {
    let (filter, handle) = reload::Layer::new(level_filter(level));
    let format = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_writer(std::io::stderr);
    let registry = tracing_subscriber::registry().with(filter);
    // journald stamps each line itself.
    if std::env::var_os("JOURNAL_STREAM").is_some() {
        registry.with(format.without_time().with_ansi(false)).init();
    } else {
        registry.with(format).init();
    }
    handle
}
