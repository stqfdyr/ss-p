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
use ssp_route::{Destination, Metadata, Network, PlainRuleSet, RuleSet};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tracing::{Level, info, warn};

const HELP: &str = "\
ssp: Shadowsocks 2022 server

Usage:
  ssp run -c <config.toml>      serve; SIGHUP reloads the configuration
  ssp check -c <config.toml>    validate a configuration
  ssp reload -c <config.toml>   reload a running server (or -s <socket>)
  ssp status -c <config.toml>   counters of a running server (or -s <socket>)
  ssp conns -c <config.toml>    open connections and UDP sessions (or -s <socket>)
  ssp conns close <id> -c <config.toml>
  ssp format -c <config.toml> [-w]
                                one layout for the config, comments kept;
                                -w rewrites the file
  ssp rule-set compile [-o out.srs] <source.json>
  ssp rule-set decompile [-o out.json] <binary.srs>
  ssp rule-set match [-f source|binary] <rule-set> <domain|ip>
                                sing-box rule-set tools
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
            // Errors are printed here and only here; under journald every
            // line of a multi-line one carries the error priority.
            let prefix = logging::line_prefix(std::io::stderr(), Level::ERROR);
            for line in format!("ssp: {e}").lines() {
                eprintln!("{prefix}{line}");
            }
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
            // Run as ExecStartPre, whose output goes to the journal.
            let prefix = logging::line_prefix(std::io::stdout(), Level::WARN);
            for warning in &config.route.warnings {
                println!("{prefix}warning: {warning}");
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
        "rule-set" => rule_set(&mut parser),
        "format" => format(&mut parser),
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

/// `ssp format`: prints the formatted configuration, or with -w rewrites
/// the file when it changes.
fn format(parser: &mut lexopt::Parser) -> Result<(), String> {
    let mut path: Option<PathBuf> = None;
    let mut write = false;
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            lexopt::Arg::Short('c') | lexopt::Arg::Long("config") => {
                path = Some(parser.value().map_err(|e| e.to_string())?.into());
            }
            lexopt::Arg::Short('w') | lexopt::Arg::Long("write") => write = true,
            other => return Err(other.unexpected().to_string()),
        }
    }
    let path = path.ok_or("usage: ssp format -c <config.toml> [-w]")?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let formatted = ssp::format::format(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    if !write {
        print!("{formatted}");
        return Ok(());
    }
    if formatted == text {
        return Ok(());
    }
    // Replace the file a symlink points to.
    let target = std::fs::canonicalize(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    replace_file(&target, formatted.as_bytes())
        .map_err(|e| format!("{}: {e}", target.display()))?;
    println!("{}", path.display());
    Ok(())
}

/// Replaces `target` with `contents` through a temporary file beside it,
/// keeping its permissions; the rename makes the change atomic for a server
/// reloading it.
fn replace_file(target: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::{
        io::Write as _,
        os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
    };
    let metadata = std::fs::metadata(target)?;
    let permissions = metadata.permissions();
    let mut temporary = target.as_os_str().to_owned();
    temporary.push(format!(".ssp-format.{}", std::process::id()));
    let temporary = PathBuf::from(temporary);
    // Created with the target's mode (the umask can only narrow it), so the
    // content, a PSK perhaps, is never readable by more users than before.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(permissions.mode())
        .open(&temporary)?;
    // The owner and group too, so the group that could read it still can and
    // no other group can. Only root may give a file to another user; anyone
    // else keeps it as their own, as with any other edit, but must keep the
    // group. Before the chmod, which a chown may clear bits of.
    let result = std::os::unix::fs::fchown(&file, Some(metadata.uid()), Some(metadata.gid()))
        .or_else(|_| std::os::unix::fs::fchown(&file, None, Some(metadata.gid())))
        .map_err(|e| {
            std::io::Error::new(e.kind(), format!("keeping group {}: {e}", metadata.gid()))
        })
        .and_then(|()| file.set_permissions(permissions))
        .and_then(|()| file.write_all(contents))
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&temporary, target));
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
        return result;
    }
    // The rename survives a crash only once the directory is on disk. Best
    // effort: the file has been replaced either way.
    if let Some(dir) = target.parent() {
        let _ = std::fs::File::open(dir).and_then(|dir| dir.sync_all());
    }
    Ok(())
}

/// `ssp rule-set compile|decompile|match`, as in sing-box.
fn rule_set(parser: &mut lexopt::Parser) -> Result<(), String> {
    let usage = || {
        "usage: ssp rule-set compile [-o out.srs] <source.json>\n       \
         ssp rule-set decompile [-o out.json] <binary.srs>\n       \
         ssp rule-set match [-f source|binary] <rule-set> <domain|ip>"
            .to_owned()
    };
    let verb = match parser.next().map_err(|e| e.to_string())? {
        Some(lexopt::Arg::Value(v)) => v.string().map_err(|e| e.to_string())?,
        _ => return Err(usage()),
    };
    let mut output: Option<PathBuf> = None;
    let mut format: Option<String> = None;
    let mut args: Vec<String> = Vec::new();
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            lexopt::Arg::Short('o') | lexopt::Arg::Long("output") => {
                output = Some(parser.value().map_err(|e| e.to_string())?.into());
            }
            lexopt::Arg::Short('f') | lexopt::Arg::Long("format") => {
                format = Some(
                    parser
                        .value()
                        .map_err(|e| e.to_string())?
                        .string()
                        .map_err(|e| e.to_string())?,
                );
            }
            lexopt::Arg::Value(v) => args.push(v.string().map_err(|e| e.to_string())?),
            other => return Err(other.unexpected().to_string()),
        }
    }
    let read = |path: &str| std::fs::read(path).map_err(|e| format!("{path}: {e}"));
    let save = |path: PathBuf, bytes: &[u8]| {
        std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))
    };
    let other_extension = |path: &str, from: &str, to: &str| {
        PathBuf::from(
            path.strip_suffix(from)
                .map_or_else(|| format!("{path}{to}"), |stem| format!("{stem}{to}")),
        )
    };
    match (verb.as_str(), args.as_slice()) {
        ("compile", [source]) if format.is_none() => {
            let plain =
                PlainRuleSet::from_json(&read(source)?).map_err(|e| format!("{source}: {e}"))?;
            let binary = plain.to_binary().map_err(|e| format!("{source}: {e}"))?;
            save(
                output.unwrap_or_else(|| other_extension(source, ".json", ".srs")),
                &binary,
            )
        }
        ("decompile", [binary]) if format.is_none() => {
            let plain =
                PlainRuleSet::from_binary(&read(binary)?).map_err(|e| format!("{binary}: {e}"))?;
            save(
                output.unwrap_or_else(|| other_extension(binary, ".srs", ".json")),
                plain.to_json().as_bytes(),
            )
        }
        ("match", [path, target]) if output.is_none() => {
            rule_set_match(path, target, format.as_deref())
        }
        _ => Err(usage()),
    }
}

/// Which top-level rules of a rule-set a domain or an address matches.
fn rule_set_match(path: &str, target: &str, format: Option<&str>) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let binary = match format {
        Some("binary") => true,
        Some("source") => false,
        None => std::path::Path::new(path)
            .extension()
            .is_some_and(|e| e == "srs"),
        Some(other) => {
            return Err(format!(
                "unknown rule-set format {other:?}; use source or binary"
            ));
        }
    };
    let set = if binary {
        RuleSet::from_binary(&bytes)
    } else {
        RuleSet::from_json(&bytes)
    }
    .map_err(|e| format!("{path}: {e}"))?;
    let mut buf = [0u8; ssp_route::MAX_DOMAIN_LEN];
    let destination = match target.parse::<std::net::IpAddr>() {
        Ok(ip) => Destination::Ip(std::net::SocketAddr::new(ip.to_canonical(), 0)),
        Err(_) => Destination::Domain(
            ssp_route::lowercase(target, &mut buf)
                .ok_or_else(|| format!("{target:?} is too long for a domain"))?,
            0,
        ),
    };
    let md = Metadata {
        network: Network::Tcp,
        source: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
        destination,
        sniffed_domain: None,
        protocol: None,
        resolved: &[],
    };
    let matched = set.matching_rules(&md);
    for i in &matched {
        println!("match rules[{i}]");
    }
    if matched.is_empty() {
        println!("no match");
    }
    Ok(())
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
    let mut method = None;
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            lexopt::Arg::Value(v) if what.is_none() => {
                what = Some(v.string().map_err(|e| e.to_string())?);
            }
            lexopt::Arg::Value(v) if method.is_none() => {
                let name = v.string().map_err(|e| e.to_string())?;
                method = Some(
                    Method::from_name(&name).ok_or_else(|| format!("unknown method {name:?}"))?,
                );
            }
            other => return Err(other.unexpected().to_string()),
        }
    }
    if what.as_deref() != Some("psk") {
        return Err("usage: ssp generate psk [METHOD]".to_owned());
    }
    let method = method.unwrap_or(Method::Aes128Gcm);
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
        .map_err(|e| e.to_string())
}

/// Reloads the configuration file on each SIGHUP; the server logs the outcome.
async fn on_hangup(mut hup: Signal, reloader: Reloader) {
    while hup.recv().await.is_some() {
        info!("SIGHUP: reloading");
        let _ = reloader.reload_from_disk().await;
    }
}
