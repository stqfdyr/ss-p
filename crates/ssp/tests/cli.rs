//! The `ssp` binary: commands, exit codes, and a server run from start to
//! SIGTERM.

#![allow(clippy::unwrap_used)]

mod common;

use std::{
    fs,
    io::Write as _,
    net::{SocketAddr, UdpSocket},
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

use ss2022::{
    Address, Method, Psk,
    client::seal_client_packet,
    udp::{HeaderKey, SeparateHeader, SessionKey},
};

use crate::common::{Scratch, free_port};

const PSK: &str = "MDEyMzQ1Njc4OWFiY2RlZg==";
const AES_128: &str = "2022-blake3-aes-128-gcm";
const AES_256: &str = "2022-blake3-aes-256-gcm";

fn ssp(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ssp"))
        .args(args)
        .env_remove("JOURNAL_STREAM")
        .env_remove("SSP_CONFIG")
        .output()
        .unwrap()
}

/// The one JSON object `ssp --json` prints.
fn json(out: &Output) -> serde_json::Value {
    let text = stdout(out);
    assert_eq!(text.lines().count(), 1, "{text}");
    serde_json::from_str(&text).unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

/// Asserts `args` fails with exit code 1 and `error` on stderr.
fn fails(args: &[&str], error: &str) {
    exits(args, 1, error);
}

/// Asserts `args` is a usage error (exit code 2) naming `error`.
fn misused(args: &[&str], error: &str) {
    exits(args, 2, error);
}

fn exits(args: &[&str], code: i32, error: &str) {
    let out = ssp(args);
    assert_eq!(out.status.code(), Some(code), "{args:?}: {}", stderr(&out));
    assert!(stderr(&out).contains(error), "{args:?}: {}", stderr(&out));
    assert_eq!(stdout(&out), "", "{args:?}");
}

fn scratch(name: &str) -> Scratch {
    Scratch::new(&format!("cli-{name}"))
}

fn config(port: u16, level: &str, extra: &str) -> String {
    format!(
        "listen = [\"127.0.0.1:{port}\"]\nmethod = \"{AES_128}\"\npsk = \"{PSK}\"\n\
         [control]\nsocket = \"control.sock\"\n[dns]\nservers = [\"127.0.0.1:9\"]\n\
         [log]\nlevel = \"{level}\"\n[route]\nblock_private = false\n{extra}"
    )
}

/// `ssp run`, killed if the test ends without stopping it.
struct Server {
    child: Child,
    log: PathBuf,
}

impl Server {
    fn start(config: &Path, log: &Path, journal_stream: Option<&str>) -> Self {
        match journal_stream {
            Some(stream) => Self::start_with_env(config, log, &[("JOURNAL_STREAM", stream)]),
            None => Self::start_with_env(config, log, &[]),
        }
    }

    /// `ssp run` with these variables set; `JOURNAL_STREAM` and
    /// `NOTIFY_SOCKET` are cleared otherwise.
    fn start_with_env(config: &Path, log: &Path, env: &[(&str, &str)]) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ssp"));
        command
            .args(["run", "-c"])
            .arg(config)
            .env_remove("JOURNAL_STREAM")
            .env_remove("NOTIFY_SOCKET")
            .envs(env.iter().copied())
            .stdout(Stdio::null())
            .stderr(fs::File::options().append(true).open(log).unwrap());
        Self {
            child: command.spawn().unwrap(),
            log: log.to_path_buf(),
        }
    }

    fn id(&self) -> u32 {
        self.child.id()
    }

    fn read_log(&self) -> String {
        read_log(&self.log)
    }

    /// Waits for `ready` while the server runs; fails with its log if it
    /// exits first or the wait times out.
    fn wait_until(&mut self, what: &str, mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready() {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!(
                    "the server exited ({status}) before {what}; its log:\n{}",
                    self.read_log()
                );
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}; the server's log:\n{}",
                self.read_log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Datagrams the server sends to a non-blocking `NOTIFY_SOCKET`, in
    /// order, while it runs.
    fn notifications(
        &mut self,
        socket: &std::os::unix::net::UnixDatagram,
        count: usize,
    ) -> Vec<String> {
        let mut got = Vec::with_capacity(count);
        let what = format!("{count} sd_notify datagram(s)");
        self.wait_until(&what, || {
            while got.len() < count
                && let Some(msg) = try_notification(socket)
            {
                got.push(msg);
            }
            got.len() == count
        });
        got
    }

    /// Sends SIGTERM and asserts a clean exit.
    fn terminate(mut self) {
        let pid = self.child.id().to_string();
        assert!(
            Command::new("kill")
                .args(["-TERM", &pid])
                .status()
                .unwrap()
                .success(),
            "sending SIGTERM failed; the server's log:\n{}",
            self.read_log()
        );
        let status = self.child.wait().unwrap();
        assert!(
            status.success(),
            "the server exited ({status}) on SIGTERM; its log:\n{}",
            self.read_log()
        );
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

/// Reads a server log for a failure message without panicking on I/O or UTF-8
/// errors and hiding the original failure.
fn read_log(path: &Path) -> String {
    match fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) => format!("<could not read {}: {e}>", path.display()),
    }
}

/// A log file that exists before the server opens it, and the
/// `JOURNAL_STREAM` value naming it.
fn log_file(dir: &Path) -> (PathBuf, String) {
    let path = dir.join("stderr");
    fs::write(&path, "").unwrap();
    let metadata = fs::metadata(&path).unwrap();
    (path, format!("{}:{}", metadata.dev(), metadata.ino()))
}

#[test]
fn a_reader_that_goes_away_ends_the_command_quietly() {
    // The read end is closed before ssp writes, so every write fails.
    for args in [&["--help"][..], &["version"][..]] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = Command::new(env!("CARGO_BIN_EXE_ssp"))
            .args(args)
            .stdout(writer)
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(141), "{args:?}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), "", "{args:?}");
    }
    // Any other stdout write error ends with 1 and says why on stderr.
    let full = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ssp"))
        .arg("version")
        .stdout(full)
        .stderr(std::process::Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("writing the result"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // A closed stderr pipe when reporting an error does not panic.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let out = Command::new(env!("CARGO_BIN_EXE_ssp"))
        .arg("no-such-command")
        .stdout(std::process::Stdio::piped())
        .stderr(writer)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn generate_prints_a_fresh_key_for_the_method() {
    for (args, method) in [
        (&["generate", "psk"][..], Method::Aes128Gcm),
        (&["generate", "psk", AES_256], Method::Aes256Gcm),
    ] {
        let first = ssp(args);
        assert!(first.status.success(), "{args:?}");
        let key = stdout(&first);
        Psk::from_base64(method, key.trim()).unwrap();
        assert_ne!(key, stdout(&ssp(args)), "{args:?}");
    }
    let out = json(&ssp(&["generate", "psk", AES_256, "--json"]));
    assert_eq!(out["method"], AES_256);
    Psk::from_base64(Method::Aes256Gcm, out["psk"].as_str().unwrap()).unwrap();
    misused(&["generate"], "Usage: ssp generate");
    misused(&["generate", "key"], "unrecognized subcommand 'key'");
    let bad = ssp(&["generate", "psk", "aes"]);
    assert_eq!(bad.status.code(), Some(2));
    assert_eq!(stdout(&bad), "");
    let err = stderr(&bad);
    assert!(err.contains("invalid value 'aes'"), "{err}");
    assert!(err.contains(AES_128) && err.contains(AES_256), "{err}");
    misused(
        &["generate", "psk", AES_128, AES_256],
        "unexpected argument",
    );
}

#[test]
fn usage_errors_exit_with_two() {
    let help = ssp(&["--help"]);
    assert!(help.status.success());
    assert!(stdout(&help).contains("Usage: ssp"));
    assert!(stdout(&help).contains("Exit status: 0 done"));
    assert_eq!(stdout(&ssp(&["help"])), stdout(&help));
    let bare = ssp(&[]);
    assert_eq!(bare.status.code(), Some(2));
    assert!(stderr(&bare).contains("Usage: ssp"));
    let version = match option_env!("SSP_COMMIT") {
        Some(commit) => format!("ssp {} ({commit})\n", env!("CARGO_PKG_VERSION")),
        None => format!("ssp {}\n", env!("CARGO_PKG_VERSION")),
    };
    assert_eq!(stdout(&ssp(&["version"])), version);
    assert_eq!(stdout(&ssp(&["--version"])), version);
    misused(&["bogus"], "unrecognized subcommand 'bogus'");
    misused(&["check", "-x"], "unexpected argument '-x'");
    misused(
        &["status", "-s", "/nonexistent", "extra"],
        "unexpected argument 'extra'",
    );
    misused(&["conns", "close", "-s", "/nonexistent"], "<IDS>");
    for filter in [
        &["--tcp"][..],
        &["--udp"],
        &["--peer", "192.0.2.1"],
        &["--target", "x"],
        &["--cc", "bbr"],
        &["--sort", "age"],
        &["--sort", "id"],
        &["--limit", "1"],
    ] {
        let mut args = vec!["conns"];
        args.extend(filter);
        args.extend(["close", "--peer", "192.0.2.1", "-s", "/nonexistent"]);
        misused(&args, "the listing filters do not apply");
    }

    misused(
        &["conns", "close", "x", "-s", "/nonexistent"],
        "invalid value 'x'",
    );
    misused(
        &["conns", "shut", "5", "-s", "/nonexistent"],
        "unrecognized subcommand 'shut'",
    );
}

#[test]
fn errors_name_their_kind() {
    // No server: exit 3, and a hint.
    exits(
        &["status", "-s", "/nonexistent/control.sock"],
        3,
        "is ssp running",
    );
    // The default configuration is /etc/ssp/config.toml, or $SSP_CONFIG.
    let missing = "/nonexistent/config.toml";
    for args in [
        &["check"][..],
        &["status"],
        &["route", "trace", "a.test:80"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_ssp"))
            .args(args)
            .env("SSP_CONFIG", missing)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let err = stderr(&out);
        assert!(err.contains(missing) && err.contains("SSP_CONFIG"), "{err}");
    }
    // An empty SSP_CONFIG is unset; an empty -c is a usage error.
    for args in [&["check"][..], &["status"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_ssp"))
            .args(args)
            .env("SSP_CONFIG", "")
            .output()
            .unwrap();
        let err = stderr(&out);
        assert_ne!(out.status.code(), Some(2), "{err}");
        if !Path::new("/etc/ssp/config.toml").exists() {
            assert!(err.starts_with("ssp: read /etc/ssp/config.toml:"), "{err}");
        }
    }
    misused(&["check", "-c", ""], "a value is required");
    // The hint is for the configuration file, not for files it names.
    let dir = scratch("psk-file");
    let file = dir.join("c.toml");
    let text = config(8388, "info", "").replace(&format!("psk = \"{PSK}\""), "psk_file = \"psk\"");
    fs::write(&file, text).unwrap();
    let out = ssp(&["check", "-c", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(!stderr(&out).contains("SSP_CONFIG"), "{}", stderr(&out));
    // -s overrides the configuration, given or from the environment.
    let out = Command::new(env!("CARGO_BIN_EXE_ssp"))
        .args(["status", "-c", missing, "-s", "/nonexistent/control.sock"])
        .env("SSP_CONFIG", missing)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(stderr(&out).contains("/nonexistent/control.sock"));
    // With --json, errors are JSON on stdout.
    for (args, kind, code) in [
        (&["bogus", "--json"][..], "usage", 2),
        (
            &["--json", "status", "-s", "/nonexistent"],
            "unreachable",
            3,
        ),
        (&["check", "-c", missing, "--json"], "failed", 1),
    ] {
        let out = ssp(args);
        assert_eq!(out.status.code(), Some(code), "{args:?}");
        assert_eq!(stderr(&out), "", "{args:?}");
        let error = &json(&out)["error"];
        assert_eq!(error["kind"], kind, "{args:?}");
        assert!(error["message"].as_str().is_some_and(|m| !m.is_empty()));
    }
}

#[test]
fn commands_lists_every_command() {
    let text = stdout(&ssp(&["commands"]));
    for name in [
        "run",
        "conns close",
        "route trace",
        "rule-set match",
        "generate psk",
    ] {
        assert!(
            text.lines().any(|l| l.starts_with(&format!("{name} "))),
            "{name}: {text}"
        );
    }
    let listed = json(&ssp(&["commands", "--json"]));
    let commands = listed["commands"].as_array().unwrap();
    assert_eq!(commands.len(), text.lines().count());
    // Each listed command has help of its own.
    for command in commands {
        let name = command["name"].as_str().unwrap();
        let mut args: Vec<&str> = name.split(' ').collect();
        args.push("--help");
        let out = ssp(&args);
        assert!(out.status.success(), "{name}");
        assert!(
            stdout(&out).contains(command["about"].as_str().unwrap()),
            "{name}"
        );
        for arg in command["args"].as_array().unwrap() {
            assert_ne!(arg["help"], "", "{name}: {arg}");
        }
    }
}

/// A control socket that closes the IDs of one request. Then it goes away,
/// or, given `second`, takes one more request and answers it with that
/// text, none if empty.
fn fake_control(socket: &Path, second: Option<&'static str>) -> std::thread::JoinHandle<()> {
    use std::io::{BufRead as _, Write as _};
    let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
    let path = socket.to_owned();
    std::thread::spawn(move || {
        let request = |stream: &std::os::unix::net::UnixStream| {
            let mut line = String::new();
            std::io::BufReader::new(stream)
                .read_line(&mut line)
                .unwrap();
            serde_json::from_str::<serde_json::Value>(&line).unwrap()
        };
        let (stream, _) = listener.accept().unwrap();
        let ids = request(&stream)["ids"].clone();
        let reply = serde_json::json!({"v": 1, "ok": {"closed": ids, "unknown": []}});
        let reply = format!("{reply}\n");
        if let Some(answer) = second {
            (&stream).write_all(reply.as_bytes()).unwrap();
            drop(stream);
            let (stream, _) = listener.accept().unwrap();
            request(&stream);
            (&stream).write_all(answer.as_bytes()).unwrap();
        } else {
            // Gone before the reply, so the next request cannot reach it.
            drop(listener);
            fs::remove_file(&path).unwrap();
            (&stream).write_all(reply.as_bytes()).unwrap();
        }
    })
}

#[test]
fn conns_close_names_what_earlier_batches_did() {
    let dir = scratch("close-batches");
    let socket = dir.join("control.sock");
    let ids: Vec<String> = (1..=200).map(|id: u32| id.to_string()).collect();
    let mut args = vec!["--json", "conns", "close", "-s", socket.to_str().unwrap()];
    args.extend(ids.iter().map(String::as_str));
    let run = |second| {
        let server = fake_control(&socket, second);
        let out = ssp(&args);
        // Unblocks the fake if ssp never came, so the test fails, not hangs.
        let _ = std::os::unix::net::UnixStream::connect(&socket);
        let _ = fs::remove_file(&socket);
        (out, server)
    };

    // The server is gone: still exit 3, with what was done before.
    let (out, server) = run(None);
    let error = &json(&out)["error"];
    assert_eq!(out.status.code(), Some(3), "{error}");
    assert_eq!(error["kind"], "unreachable", "{error}");
    assert_eq!(error["closed"].as_array().unwrap().len(), 128, "{error}");
    assert_eq!(error["unknown"], serde_json::json!([]), "{error}");
    assert_eq!(error["unconfirmed"], serde_json::json!([]), "{error}");
    assert_eq!(error["pending"].as_array().unwrap().len(), 72, "{error}");
    assert_eq!(error["pending"][0], 129, "{error}");
    let message = error["message"].as_str().unwrap();
    assert!(message.contains("earlier batches closed 1 2 3"), "{error}");
    assert!(message.contains("not sent: 129 130"), "{error}");
    assert!(!message.contains("found no connection"), "{error}");
    server.join().unwrap();

    // A single batch sent and not answered: all of it may have been done.
    let one = [
        "--json",
        "conns",
        "close",
        "-s",
        socket.to_str().unwrap(),
        "5",
        "6",
    ];
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        use std::io::BufRead as _;
        let (stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        std::io::BufReader::new(&stream)
            .read_line(&mut line)
            .unwrap();
    });
    let out = ssp(&one);
    let _ = std::os::unix::net::UnixStream::connect(&socket);
    server.join().unwrap();
    fs::remove_file(&socket).unwrap();
    let error = &json(&out)["error"];
    assert_eq!(out.status.code(), Some(1), "{error}");
    assert_eq!(error["unconfirmed"], serde_json::json!([5, 6]), "{error}");
    assert_eq!(error["pending"], serde_json::json!([]), "{error}");
    let message = error["message"].as_str().unwrap();
    assert!(message.ends_with("; unconfirmed: 5 6"), "{error}");
    assert!(!message.contains("earlier batches"), "{error}");
    assert!(!message.contains("not sent"), "{error}");

    // The second batch was sent and not answered: it may have been done.
    let (out, server) = run(Some(""));
    let error = &json(&out)["error"];
    assert_eq!(out.status.code(), Some(1), "{error}");
    assert_eq!(error["closed"].as_array().unwrap().len(), 128, "{error}");
    assert_eq!(
        error["unconfirmed"].as_array().unwrap().len(),
        72,
        "{error}"
    );
    assert_eq!(error["pending"], serde_json::json!([]), "{error}");
    let message = error["message"].as_str().unwrap();
    assert!(message.contains("unconfirmed: 129 130"), "{error}");
    server.join().unwrap();

    // The second batch was refused: not done.
    let (out, server) = run(Some("{\"v\":1,\"error\":\"bad request\"}\n"));
    let error = &json(&out)["error"];
    assert_eq!(out.status.code(), Some(1), "{error}");
    assert_eq!(error["unconfirmed"], serde_json::json!([]), "{error}");
    assert_eq!(error["pending"].as_array().unwrap().len(), 72, "{error}");
    let message = error["message"].as_str().unwrap();
    assert!(
        message.starts_with("bad request; earlier batches closed 1 2"),
        "{error}"
    );
    server.join().unwrap();
}

#[test]
fn route_trace_arguments() {
    let dir = scratch("route-trace");
    let path = dir.join("c.toml");
    fs::write(&path, config(free_port(), "info", "")).unwrap();
    let cfg = path.to_str().unwrap();
    misused(&["route"], "Usage: ssp route");
    misused(
        &["route", "bogus", "-c", cfg, "192.0.2.1:80"],
        "unrecognized subcommand",
    );
    misused(&["route", "trace", "-c", cfg], "<TARGET>");
    misused(
        &["route", "trace", "-c", cfg, "192.0.2.1:80", "192.0.2.2:80"],
        "192.0.2.2:80",
    );
    misused(
        &["route", "trace", "-c", cfg, "--source", "x", "192.0.2.1:80"],
        "invalid value 'x'",
    );
    misused(&["route", "trace", "-c", cfg, "192.0.2.1"], "use ip:port");
    misused(
        &[
            "route",
            "trace",
            "-c",
            cfg,
            "--sniff",
            "ftp",
            "192.0.2.1:80",
        ],
        "use tls, http or quic",
    );
    let out = ssp(&["route", "trace", "-c", cfg, "--udp", "192.0.2.1:80"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("   send to 192.0.2.1:80 "),
        "{}",
        stdout(&out)
    );
    let traced = json(&ssp(&[
        "route",
        "trace",
        "-c",
        cfg,
        "--json",
        "192.0.2.1:80",
    ]));
    assert_eq!(traced["outcome"], "direct");
    assert_eq!(traced["verdict"], "direct to 192.0.2.1:80");
    assert_eq!(traced["steps"], serde_json::json!(["final: direct"]));
    assert_eq!(traced["warnings"], serde_json::json!([]));
    assert_eq!(traced["plan"][0], "dial [192.0.2.1] (as_is)");
}

#[test]
fn check_prints_warnings_and_rejects_invalid_files() {
    let dir = scratch("check");
    let file = dir.join("config.toml");
    let path = file.to_str().unwrap();
    fs::write(&file, config(8388, "info", "")).unwrap();
    assert_eq!(stdout(&ssp(&["check", "-c", path])), "ok\n");
    let remote = "cache_dir = \".\"\n[[route.rule_set]]\ntag = \"x\"\ntype = \"remote\"\n\
                  url = \"http://127.0.0.1:9/x.srs\"\n";
    fs::write(&file, config(8388, "info", remote)).unwrap();
    let out = stdout(&ssp(&["check", "-c", path]));
    assert!(
        out.contains("warning: rule-set \"x\": downloaded without TLS"),
        "{out}"
    );
    assert!(out.ends_with("ok\n"), "{out}");
    let checked = json(&ssp(&["check", "-c", path, "--json"]));
    assert!(
        checked["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("downloaded without TLS")),
        "{checked}"
    );
    // The default path, from the environment.
    let out = Command::new(env!("CARGO_BIN_EXE_ssp"))
        .arg("check")
        .env("SSP_CONFIG", path)
        .output()
        .unwrap();
    assert!(stdout(&out).ends_with("ok\n"), "{}", stderr(&out));
    fs::write(&file, "listen = [").unwrap();
    fails(&["check", "-c", path], "parse");
}

/// One datagram from a non-blocking `NOTIFY_SOCKET`, if one is queued.
fn try_notification(socket: &std::os::unix::net::UnixDatagram) -> Option<String> {
    let mut buf = [0u8; 256];
    loop {
        // A signal to this process (the test's own SIGHUP to the child
        // does not count, but others may) interrupts the call.
        match socket.recv(&mut buf) {
            Ok(n) => return Some(String::from_utf8(buf[..n].to_vec()).unwrap()),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return None,
            Err(e) => panic!("{e}"),
        }
    }
}

#[test]
fn systemd_hears_ready_reloading_and_stopping_and_sighup_reloads() {
    use std::os::linux::net::SocketAddrExt as _;
    let dir = scratch("notify");
    let file = dir.join("config.toml");
    fs::write(&file, config(free_port(), "info", "")).unwrap();
    let (log, _) = log_file(&dir);
    let path = dir.join("notify");
    let abstract_name = format!("ssp-test-notify-{}", std::process::id());
    let by_path = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
    let by_name = std::os::unix::net::UnixDatagram::bind_addr(
        &std::os::unix::net::SocketAddr::from_abstract_name(&abstract_name).unwrap(),
    )
    .unwrap();
    by_path.set_nonblocking(true).unwrap();
    by_name.set_nonblocking(true).unwrap();
    for (socket, value) in [
        (&by_path, path.to_str().unwrap().to_owned()),
        (&by_name, format!("@{abstract_name}")),
    ] {
        let mut server = Server::start_with_env(&file, &log, &[("NOTIFY_SOCKET", &value)]);
        assert_eq!(server.notifications(socket, 1), ["READY=1"]);
        let pid = server.id().to_string();
        assert!(
            Command::new("kill")
                .args(["-HUP", &pid])
                .status()
                .unwrap()
                .success()
        );
        let reload = server.notifications(socket, 2);
        let usec = reload[0]
            .strip_prefix("RELOADING=1\nMONOTONIC_USEC=")
            .unwrap();
        assert!(usec.parse::<u64>().unwrap() > 0, "{}", reload[0]);
        assert_eq!(reload[1], "READY=1");
        server.terminate();
        assert_eq!(
            try_notification(socket).as_deref(),
            Some("STOPPING=1"),
            "the server's log:\n{}",
            read_log(&log)
        );
    }
    let log = read(&log);
    assert_eq!(log.matches("configuration reloaded").count(), 2, "{log}");
}

#[test]
fn format_prints_or_rewrites_in_place() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = scratch("format");
    let file = dir.join("config.toml");
    let link = dir.join("link.toml");
    let path = file.to_str().unwrap();
    let messy = "  listen=[\"[::]:8388\"]   # all\n[log]\nlevel = \"info\"\n";
    let tidy = "listen = [\"[::]:8388\"] # all\n\n[log]\nlevel = \"info\"\n";
    fs::write(&file, messy).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    std::os::unix::fs::symlink(&file, &link).unwrap();
    // As root, give the file away to check the owner and group are kept.
    let owner = if fs::metadata(&file).unwrap().uid() == 0 {
        std::os::unix::fs::chown(&file, Some(65_534), Some(65_534)).unwrap();
        65_534
    } else {
        fs::metadata(&file).unwrap().uid()
    };

    assert_eq!(stdout(&ssp(&["format", "-c", path])), tidy);
    assert_eq!(read(&file), messy, "printing leaves the file alone");

    // Through the symlink: the target is replaced, the link stays.
    let out = ssp(&["format", "-w", "-c", link.to_str().unwrap()]);
    assert_eq!(stdout(&out), format!("{}\n", link.display()));
    assert_eq!(read(&file), tidy);
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    let metadata = fs::metadata(&file).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o640);
    assert_eq!(metadata.uid(), owner);
    if owner == 65_534 {
        assert_eq!(metadata.gid(), 65_534);
    }
    let names: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 2, "temporary file left behind: {names:?}");

    // Already formatted: not written, nothing printed.
    let out = ssp(&["format", "-w", "-c", path]);
    assert_eq!(stdout(&out), "");
    assert_eq!(fs::metadata(&file).unwrap().ino(), metadata.ino());

    // A change of value is refused and the file kept.
    let multiline = "a = \"\"\"x  \ny\"\"\"\n";
    fs::write(&file, multiline).unwrap();
    fails(&["format", "-w", "-c", path], "change a value");
    assert_eq!(read(&file), multiline);
    fs::write(&file, messy).unwrap();
    assert_eq!(
        json(&ssp(&["format", "-c", path, "--json"]))["formatted"],
        tidy
    );
    let written = json(&ssp(&["format", "-w", "-c", path, "--json"]));
    assert_eq!(written["changed"], true);
    assert_eq!(read(&file), tidy);
    let written = json(&ssp(&["format", "-w", "-c", path, "--json"]));
    assert_eq!(written["changed"], false);
}

#[test]
fn config_reads_and_edits_the_file() {
    let dir = scratch("config");
    let port = free_port();
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    let text = format!(
        "# kept\n{}",
        config(port, "info", "[tcp]\nidle_timeout = \"5m\" # clients\n")
    );
    fs::write(&file, &text).unwrap();
    let run = |args: &[&str]| {
        let mut all = args.to_vec();
        all.extend(["-c", cfg]);
        ssp(&all)
    };

    // The file: values with defaults, the PSK masked unless asked.
    let shown = stdout(&run(&["config", "show"]));
    assert!(shown.contains("\nidle_timeout = \"5m\"\n"), "{shown}");
    assert!(
        shown.contains("\nconnect_timeout = \"5s\" # default\n"),
        "{shown}"
    );
    assert!(shown.contains("psk = \"<hidden sha256:"), "{shown}");
    assert!(!shown.contains(PSK), "{shown}");
    assert!(stdout(&run(&["config", "show", "--reveal"])).contains(PSK));
    let values = json(&run(&["config", "show", "--json"]));
    assert_eq!(values["config"]["tcp"]["keepalive"], "1m");
    assert!(
        values["defaults"]
            .as_array()
            .unwrap()
            .contains(&"tcp.keepalive".into())
    );
    assert_eq!(stdout(&run(&["config", "get", "tcp.idle_timeout"])), "5m\n");
    assert_eq!(
        json(&run(&["config", "get", "udp.enabled", "--json"])),
        serde_json::json!({"key": "udp.enabled", "value": true, "default": true})
    );
    exits(
        &["config", "get", "tcp.nope", "-c", cfg],
        1,
        "tcp has no key \"nope\"; it has",
    );
    misused(
        &["config", "get", "tcp..x", "-c", cfg],
        "each part is a bare key",
    );
    misused(&["config", "get", "-s", "x.sock", "tcp"], "add --live");
    misused(
        &["config", "show", "--live", "--reveal", "-c", cfg],
        "--reveal",
    );

    // Edits keep comments, and an invalid result is refused unwritten.
    let edited = stdout(&run(&["config", "set", "tcp.idle_timeout", "10m"]));
    assert_eq!(edited, "tcp.idle_timeout = \"10m\"\n");
    assert_eq!(read(&file), text.replace("\"5m\"", "\"10m\""));
    let inode = fs::metadata(&file).unwrap().ino();
    let same = json(&run(&[
        "config",
        "set",
        "tcp.idle_timeout",
        "10m",
        "--json",
    ]));
    assert_eq!(same["changed"], false);
    assert_eq!(same["reload"], serde_json::Value::Null);
    assert_eq!(
        fs::metadata(&file).unwrap().ino(),
        inode,
        "unchanged: not rewritten"
    );
    let before = read(&file);
    fails(
        &["config", "set", "tcp.idle_timeout", "300", "-c", cfg],
        "expected a string",
    );
    fails(
        &["config", "set", "route.final", "proxy", "-c", cfg],
        "use direct or block",
    );
    fails(
        &["config", "set", "listen.x", "1", "-c", cfg],
        "listen is an array",
    );
    assert_eq!(read(&file), before);
    let names: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 1, "temporary file left behind: {names:?}");
    let psk = json(&run(&["config", "set", "psk", PSK, "--json"]));
    assert!(
        psk["value"]
            .as_str()
            .unwrap()
            .starts_with("<hidden sha256:"),
        "{psk}"
    );
    assert_eq!(
        stdout(&run(&["config", "unset", "dns.timeout"])),
        "dns.timeout is not in the file\n"
    );
}

/// Edits that are refused before the file is touched, and values from stdin.
#[test]
fn config_edits_guard_the_file() {
    let dir = scratch("config-guards");
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    let text = config(free_port(), "info", "[tcp]\n");
    fs::write(&file, &text).unwrap();
    let run = |args: &[&str]| {
        let mut all = args.to_vec();
        all.extend(["-c", cfg]);
        ssp(&all)
    };

    // A value from stdin keeps a PSK off the command line.
    let mut child = Command::new(env!("CARGO_BIN_EXE_ssp"))
        .args(["config", "set", "psk", "-", "-c", cfg])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PSK}\n").as_bytes())
        .unwrap();
    assert!(child.wait_with_output().unwrap().status.success());
    assert!(read(&file).contains(&format!("psk = \"{PSK}\"")));
    // Text that starts as TOML must be TOML.
    misused(
        &["config", "set", "control.socket", "\"/x.sock", "-c", cfg],
        "not a TOML value",
    );
    // An invalid file is not blamed on the edit.
    fs::write(
        &file,
        read(&file).replace("[tcp]\n", "[tcp]\nkeepalive = \"1ms\"\n"),
    )
    .unwrap();
    fails(
        &["config", "set", "log.level", "debug", "-c", cfg],
        "already invalid, so left as it is: tcp.keepalive must be whole seconds",
    );
    fails(
        &["config", "set", "method", "bogus", "-c", cfg],
        "already invalid (tcp.keepalive must be whole seconds from 1s to 32767s), and with the edit, left as it is: ",
    );

    // An unreadable psk_file: other keys can be edited, the key and the
    // method it must fit cannot.
    fs::write(&file, &text).unwrap();
    fs::write(
        &file,
        read(&file).replace(&format!("psk = \"{PSK}\""), "psk_file = \"missing\""),
    )
    .unwrap();
    let edited = run(&["config", "set", "log.level", "debug"]);
    assert!(edited.status.success(), "{}", stderr(&edited));
    assert!(stdout(&edited).starts_with("warning: psk_file: read "));
    for (key, value) in [("method", AES_256), ("psk_file", "other")] {
        fails(
            &["config", "set", key, value, "-c", cfg],
            "psk_file cannot be read here",
        );
    }
    fails(
        &["config", "unset", "psk_file", "-c", cfg],
        "set exactly one of psk and psk_file",
    );
}

/// A path JSON cannot hold as it is: the result says what was written.
#[test]
fn config_edit_reports_a_non_utf8_path() {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = scratch("config-non-utf8");
    let file = dir.join(std::ffi::OsStr::from_bytes(b"c\xff.toml"));
    fs::write(&file, config(free_port(), "info", "")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ssp"))
        .args(["config", "set", "tcp.idle_timeout", "7m", "--json", "-c"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stdout(&out));
    let edited = json(&out);
    assert_eq!(edited["path"], file.to_string_lossy().as_ref());
    assert_eq!(edited["changed"], true);
}

/// What a reload would change, and edits that reload.
#[test]
fn config_compares_with_and_reloads_the_running_server() {
    let dir = scratch("config-live");
    let port = free_port();
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    let text = format!(
        "# kept\n{}",
        config(port, "info", "[tcp]\nidle_timeout = \"5m\" # clients\n")
    );
    fs::write(&file, &text).unwrap();
    let run = |args: &[&str]| {
        let mut all = args.to_vec();
        all.extend(["-c", cfg]);
        ssp(&all)
    };

    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    assert_eq!(stdout(&run(&["config", "diff"])), "no changes\n");
    // A level set by `ssp log level` is in force until the next reload.
    run(&["log", "level", "warn"]);
    assert_eq!(
        stdout(&run(&["config", "get", "--live", "log.level"])),
        "warn\n"
    );
    assert_eq!(
        stdout(&run(&["config", "diff"])),
        "log.level: \"warn\" -> \"info\"\n"
    );
    let defaults = json(&run(&["config", "show", "--live", "--json"]))["defaults"].clone();
    assert!(
        defaults
            .as_array()
            .unwrap()
            .contains(&"tcp.connect_timeout".into()),
        "{defaults}"
    );
    run(&["log", "level", "info"]);
    run(&["config", "set", "log.level", "debug"]);
    run(&["config", "unset", "tcp.idle_timeout"]);
    let diff = json(&run(&["config", "diff", "--json"]));
    assert_eq!(
        diff["changes"],
        serde_json::json!([
            {"key": "log.level", "from": "info", "to": "debug"},
            {"key": "tcp.idle_timeout", "from": "5m", "to": "0s"},
        ])
    );
    assert_eq!(diff["check"]["ok"], true);
    assert_eq!(
        stdout(&run(&["config", "get", "--live", "log.level"])),
        "info\n"
    );
    let reloaded = json(&run(&[
        "config",
        "set",
        "--reload",
        "route.final",
        "block",
        "--json",
    ]));
    assert_eq!(
        reloaded["reload"],
        serde_json::json!({"ok": true, "error": null})
    );
    assert_eq!(
        stdout(&run(&["config", "get", "--live", "log.level"])),
        "debug\n"
    );
    assert_eq!(
        stdout(&run(&["config", "get", "--live", "route.final"])),
        "block\n"
    );
    assert_eq!(stdout(&run(&["config", "diff"])), "no changes\n");
    let live = json(&run(&["config", "show", "--live", "--json"]));
    assert_eq!(live["config"]["route"]["final"], "block");
    assert!(!live.to_string().contains(PSK));
    // A file that would not load: the diff says so and fails.
    fs::write(&file, read(&file).replace(AES_128, AES_256)).unwrap();
    let out = run(&["config", "diff"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stdout(&out),
        format!(
            "method: \"{AES_128}\" -> \"{AES_256}\"\na reload would fail: psk: {AES_256} needs a 32-byte PSK, got 16 bytes\n"
        )
    );
    server.terminate();
    // A reload with no server: written, then reported, exit 1.
    fs::write(&file, &text).unwrap();
    let out = run(&["config", "set", "--reload", "log.level", "warn"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(
        stdout(&out).starts_with("log.level = \"warn\"\nreload failed: "),
        "{}",
        stdout(&out)
    );
    assert!(read(&file).contains("level = \"warn\""));
}

/// A DNS server on 127.0.0.1, TCP and UDP on one port, answering every
/// A query with 192.0.2.1.
fn dns_responder() -> SocketAddr {
    fn answer(query: &[u8]) -> Vec<u8> {
        // The question ends after the name's zero byte, type and class.
        let end = 12 + query[12..].iter().position(|&b| b == 0).unwrap() + 1 + 4;
        let mut reply = query[..end].to_vec();
        reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        reply.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        reply
    }
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = udp.local_addr().unwrap();
    let tcp = std::net::TcpListener::bind(addr).unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = udp.recv_from(&mut buf) {
            let _ = udp.send_to(&answer(&buf[..n]), from);
        }
    });
    std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        for mut stream in tcp.incoming().flatten() {
            let mut len = [0u8; 2];
            let mut query = vec![0u8; 512];
            if stream.read_exact(&mut len).is_ok() {
                let query = &mut query[..usize::from(u16::from_be_bytes(len))];
                if stream.read_exact(query).is_ok() {
                    let reply = answer(query);
                    let mut framed = u16::try_from(reply.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend_from_slice(&reply);
                    let _ = stream.write_all(&framed);
                }
            }
        }
    });
    addr
}

/// The status of doctor's check `name`, if it ran.
fn check_status(report: &serde_json::Value, name: &str) -> Option<String> {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .map(|c| c["status"].as_str().unwrap().to_owned())
}

/// Doctor against a running server on `file`, whose level is info.
fn doctor_follows_the_running_server(dir: &Path, file: &Path) {
    let cfg = file.to_str().unwrap();
    // Doctor: the server, the file it runs, the PSK's file mode.
    let report = json(&ssp(&["doctor", "-c", cfg, "--no-probe", "--json"]));
    let status = |name: &str| check_status(&report, name);
    assert_eq!(status("config").as_deref(), Some("pass"), "{report}");
    assert_eq!(status("psk").as_deref(), Some("pass"), "{report}");
    assert_eq!(status("server").as_deref(), Some("pass"), "{report}");
    assert_eq!(
        status("config in force").as_deref(),
        Some("pass"),
        "{report}"
    );
    assert_eq!(status("dns").as_deref(), Some("pass"), "{report}");
    assert_eq!(status("probe tcp"), None, "--no-probe");
    assert_eq!(status("log level"), None, "{report}");
    assert_eq!(report["fail"], 0);
    // A temporary log level is not a file the server lags behind.
    ssp(&["log", "level", "debug", "-c", cfg]);
    let report = json(&ssp(&["doctor", "-c", cfg, "--no-probe", "--json"]));
    let status = |name: &str| check_status(&report, name);
    assert_eq!(status("log level").as_deref(), Some("warn"), "{report}");
    assert_eq!(
        status("config in force").as_deref(),
        Some("pass"),
        "{report}"
    );
    // Another file naming the same socket is not the one the server reloads.
    let other = dir.join("other.toml");
    fs::copy(file, &other).unwrap();
    let report = json(&ssp(&[
        "doctor",
        "-c",
        other.to_str().unwrap(),
        "--no-probe",
        "--json",
    ]));
    assert_eq!(
        check_status(&report, "config in force").as_deref(),
        Some("warn"),
        "{report}"
    );
    assert!(
        report
            .to_string()
            .contains("a reload re-reads its own file"),
        "{report}"
    );
    assert_eq!(check_status(&report, "log level").as_deref(), Some("warn"));
    ssp(&["log", "level", "info", "-c", cfg]);
    fs::write(
        file,
        read(file).replace("level = \"info\"", "level = \"debug\""),
    )
    .unwrap();
    let report = json(&ssp(&["doctor", "-c", cfg, "--no-probe", "--json"]));
    assert!(
        report
            .to_string()
            .contains("1 key(s) differ from the file (log.level)"),
        "{report}"
    );
}

/// The JSON lines of a server log with `msg`.
fn records(log: &Path, msg: &str) -> Vec<serde_json::Value> {
    read(log)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|r| r["msg"] == msg)
        .collect()
}

/// Changes the level and back under JSON: the line saying so is a warn
/// whatever the new level, and no line has `time`, `level` or `msg`
/// twice (a field of that name would add a second).
fn levels_change_without_a_second_level(server: &mut Server, log: &Path, socket: &str) {
    for level in ["debug", "info"] {
        let set = ssp(&["log", "level", level, "-s", socket]);
        assert!(set.status.success(), "{}", stderr(&set));
    }
    server.wait_until("the level changes", || {
        records(log, "log level changed").len() == 2
    });
    let changed = &records(log, "log level changed")[0];
    assert_eq!(changed["level"], "warn", "{changed}");
    assert_eq!(changed["to"], "debug", "{changed}");
    for line in read(log).lines() {
        for key in ["\"time\":", "\"level\":", "\"msg\":"] {
            assert_eq!(line.matches(key).count(), 1, "{line}");
        }
    }
}

#[test]
fn access_records_tell_what_became_of_each_destination() {
    let dir = scratch("access");
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    let dns = dns_responder().to_string();
    let text = config(free_port(), "info", "").replace("127.0.0.1:9", &dns);
    let json_access = text.replace(
        "[log]\nlevel = \"info\"\n",
        "[log]\nlevel = \"info\"\nformat = \"json\"\naccess = true\n",
    );
    fs::write(&file, &json_access).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    let socket = dir.join("control.sock");
    let socket = socket.to_str().unwrap();

    assert!(
        ssp(&["probe", "-c", cfg, "--target", &dns])
            .status
            .success()
    );
    server.wait_until("the tcp record", || !records(&log, "tcp closed").is_empty());
    let tcp = &records(&log, "tcp closed")[0];
    assert_eq!(tcp["level"], "info", "{tcp}");
    assert!(
        tcp["time"].as_str().is_some_and(|t| t.ends_with('Z')),
        "{tcp}"
    );
    assert!(tcp["id"].is_u64(), "{tcp}");
    assert_eq!(
        tcp["peer"].as_str().unwrap().split(':').next(),
        Some("127.0.0.1")
    );
    for (key, want) in [
        ("target", dns.as_str()),
        ("rule", "final"),
        ("action", "direct"),
        ("remote", dns.as_str()),
        ("end", "eof"),
    ] {
        assert_eq!(tcp[key], want, "{key}: {tcp}");
    }
    for key in ["up", "down", "connect_ms", "duration_ms"] {
        assert!(tcp[key].is_u64(), "{key}: {tcp}");
    }
    assert!(
        tcp["up"].as_u64() > Some(0) && tcp["down"].as_u64() > Some(0),
        "{tcp}"
    );
    assert!(tcp.get("error").is_none(), "{tcp}");

    let routed = &records(&log, "udp routed")[0];
    assert_eq!(
        routed["peer"].as_str().unwrap().split(':').next(),
        Some("127.0.0.1")
    );
    for (key, want) in [
        ("target", dns.as_str()),
        ("rule", "final"),
        ("action", "direct"),
        ("remote", dns.as_str()),
    ] {
        assert_eq!(routed[key], want, "{key}: {routed}");
    }
    // A session's record comes when it ends.
    assert_eq!(records(&log, "udp closed"), Vec::<serde_json::Value>::new());
    let closed = ssp(&["conns", "close", "--peer", "127.0.0.1", "-s", socket]);
    assert!(closed.status.success(), "{}", stderr(&closed));
    server.wait_until("the udp record", || !records(&log, "udp closed").is_empty());
    let udp = &records(&log, "udp closed")[0];
    assert_eq!(udp["id"], routed["id"], "{udp}");
    assert_eq!(udp["end"], "closed", "{udp}");
    assert_eq!(udp["destinations"], 1, "{udp}");
    assert!(
        udp["session"].as_str().is_some_and(|s| s.len() == 16),
        "{udp}"
    );

    levels_change_without_a_second_level(&mut server, &log, socket);

    // Back to text, access off: records drop to debug, lines are logfmt.
    fs::write(&file, &text).unwrap();
    assert!(ssp(&["reload", "-s", socket]).status.success());
    let before = read(&log).len();
    assert!(
        ssp(&["probe", "-c", cfg, "--target", &dns, "--tcp"])
            .status
            .success()
    );
    server.terminate();
    let after = &read(&log)[before..];
    assert!(!after.contains("tcp closed"), "{after}");
    let stopped = after.lines().last().unwrap();
    let (time, rest) = stopped.split_once(' ').unwrap();
    assert!(time.ends_with('Z'), "{stopped}");
    assert_eq!(rest, "INFO stopped");

    log_reads_back(&log, tcp, routed);
}

/// `ssp log` finds the records the server wrote, JSON and text lines alike.
fn log_reads_back(log: &Path, tcp: &serde_json::Value, routed: &serde_json::Value) {
    let log = log.to_str().unwrap();
    let tcp_back = json(&ssp(&["log", "conns", "--file", log, "--json"]));
    assert_eq!(
        tcp_back["records"].as_array().unwrap().len(),
        1,
        "{tcp_back}"
    );
    for key in ["id", "peer", "target", "remote", "up", "down", "end"] {
        assert_eq!(tcp_back["records"][0][key], tcp[key], "{key}: {tcp_back}");
    }
    let udp_back = json(&ssp(&["log", "conns", "--udp", "--file", log, "--json"]));
    assert_eq!(udp_back["records"][0]["id"], routed["id"], "{udp_back}");
    let errors = json(&ssp(&["log", "errors", "--file", log, "--json"]));
    // Level changes are logged at warn so that going quieter shows too.
    let problems = errors["problems"].as_array().unwrap();
    assert!(
        problems.iter().all(|p| p["msg"] == "log level changed"),
        "{errors}"
    );
}

/// A log in both formats, as a server that changed `[log] format` leaves it.
const ANALYSED: &str = r#"WARN rule-set download failed tag=ads error="untimed"
WARN b untimed
WARN a untimed
2026-12-08T01:00:00Z INFO serving listen=[::1]:18885
2026-12-08T01:10:00Z INFO stats interval_s=600 tcp_open=3 tcp_new=10 udp_open=1 udp_new=2 up=1000 down=50000 tcp_rejected="auth=2" udp_rejected=none rss=10485760
{"time":"2026-12-08T01:20:00Z","level":"info","msg":"stats","interval_s":600,"tcp_open":5,"tcp_new":4,"udp_open":0,"udp_new":0,"up":24,"down":1024,"tcp_rejected":"auth=1 limit=1","udp_rejected":"none","rss":20971520}
2026-12-08T01:30:00Z INFO tcp closed id=1 peer=192.0.2.7:5000 target=example.com:443 protocol=tls sniffed=www.example.com rule=0 action=direct remote=203.0.113.1:443 connect_ms=12 up=100 down=2000 duration_ms=1500 end=eof
2026-12-08T01:31:00Z INFO tcp closed id=2 peer=192.0.2.7:5001 target=bad.test:443 rule=final action=direct up=0 down=0 duration_ms=5 end=dial error="no address"
2026-12-08T01:31:30Z WARN rule-set download failed tag=ads error="timed out"
{"time":"2026-12-08T01:32:00Z","level":"info","msg":"tcp closed","id":3,"peer":"[2001:db8::2]:6000","target":"203.0.113.9:80","rule":"1","action":"block","up":0,"down":0,"duration_ms":0,"end":"rule"}
not a record
2026-12-08T01:42:00Z WARN rule-set download failed tag=ads error="dns failed"
2026-12-08T01:05:00Z WARN rule-set download failed tag=ads error="early"
2026-12-08T01:33:00Z INFO udp routed id=4 peer=192.0.2.7:5002 target=dns.test:53 rule=final action=direct remote=203.0.113.53:53
2026-12-08T01:50:00Z ERROR control socket failed
2026-12-08T02:05:00Z INFO stats interval_s=600 tcp_open=0 tcp_new=1 udp_open=0 udp_new=0 up=1 down=2 tcp_rejected=none udp_rejected=none rss=10485760
"#;

/// `ssp log` on `ANALYSED`, from a file.
fn analyse(file: &Path, args: &[&str]) -> serde_json::Value {
    let mut all = vec!["log"];
    all.extend_from_slice(args);
    all.extend_from_slice(&["--file", file.to_str().unwrap(), "--json"]);
    let out = ssp(&all);
    assert!(out.status.success(), "{all:?}: {}", stderr(&out));
    json(&out)
}

fn ids(report: &serde_json::Value) -> Vec<u64> {
    report["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_u64().unwrap())
        .collect()
}

fn analysed(name: &str) -> (Scratch, PathBuf) {
    let dir = scratch(name);
    let file = dir.join("ssp.log");
    fs::write(&file, ANALYSED).unwrap();
    (dir, file)
}

#[test]
fn log_stats_and_top_read_both_formats() {
    let (_dir, file) = analysed("log-stats");
    let stats = analyse(&file, &["stats", "--every", "1h"]);
    let rows = stats["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{stats}");
    assert_eq!(rows[0]["start"], 1_796_691_600);
    for (key, want) in [
        ("starts", 1),
        ("tcp_new", 14),
        ("udp_new", 2),
        ("up", 1024),
        ("down", 51_024),
        ("tcp_open", 5),
        ("rss", 20_971_520),
    ] {
        assert_eq!(rows[0][key], want, "{key}: {stats}");
    }
    assert_eq!(
        rows[0]["tcp_rejected"],
        serde_json::json!({"auth": 3, "limit": 1})
    );
    assert_eq!(rows[0]["udp_rejected"], serde_json::json!({}));
    assert_eq!(stats["total"]["tcp_new"], 15);
    assert_eq!(stats["total"].get("start"), None, "{stats}");
    let text = stdout(&ssp(&["log", "stats", "--file", file.to_str().unwrap()]));
    assert!(text.lines().last().unwrap().starts_with("total "), "{text}");
    assert!(
        text.lines()
            .nth(1)
            .unwrap()
            .starts_with("2026-12-08 01:00:00 "),
        "{text}"
    );
    assert!(text.contains("tcp auth=3 limit=1"), "{text}");

    let top = analyse(&file, &["top"]);
    assert_eq!(top["records"], 3);
    let keys = |report: &serde_json::Value| -> Vec<String> {
        report["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["key"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(keys(&top), ["www.example.com", "203.0.113.9", "bad.test"]);
    assert_eq!(
        (&top["rows"][0]["up"], &top["rows"][0]["down"]),
        (&100.into(), &2000.into())
    );
    let peers = analyse(&file, &["top", "--by", "peer"]);
    assert_eq!(keys(&peers), ["192.0.2.7", "2001:db8::2"]);
    assert_eq!(
        (
            peers["rows"][0]["count"].as_u64(),
            peers["rows"][0]["failed"].as_u64()
        ),
        (Some(2), Some(1))
    );
    assert_eq!(
        keys(&analyse(&file, &["top", "--sort", "failed", "-n", "1"])),
        ["bad.test"]
    );
    assert_eq!(
        keys(&analyse(&file, &["top", "--by", "error"])),
        ["no address"]
    );
}

#[test]
fn log_conns_and_errors_read_both_formats() {
    let (_dir, file) = analysed("log-conns");
    for (args, want) in [
        (&[][..], &[1, 2, 3][..]),
        (&["--failed"], &[2]),
        (&["--peer", "2001:db8::2"], &[3]),
        (&["--peer", "::ffff:192.0.2.7"], &[1, 2]),
        (&["--host", "EXAMPLE"], &[1]),
        (&["--host", "443"], &[]),
        (&["--end", "rule,eof"], &[1, 3]),
        (&["--rule", "final"], &[2]),
        (&["--id", "3"], &[3]),
        (&["-n", "1"], &[3]),
        (
            &["--since", "2026-12-08T01:31", "--until", "2026-12-08 01:32"],
            &[2],
        ),
    ] {
        let mut all = vec!["conns"];
        all.extend_from_slice(args);
        assert_eq!(ids(&analyse(&file, &all)), want, "{args:?}");
    }
    let text = stdout(&ssp(&[
        "log",
        "conns",
        "--failed",
        "--file",
        file.to_str().unwrap(),
    ]));
    assert_eq!(
        text,
        "2026-12-08 01:31:00 #2 192.0.2.7:5001 bad.test:443 rule=final direct dial 0 B/0 B 0.0s: no address\n"
    );

    // Untimed lines count without a range; ties go by level, then message;
    // a line out of order moves neither the last time nor the example.
    let errors = analyse(&file, &["errors"]);
    assert_eq!(
        errors["problems"],
        serde_json::json!([
            {"level": "warn", "msg": "rule-set download failed", "count": 4,
             "first": 1_796_691_900, "last": 1_796_694_120, "example": "tag=ads error=\"dns failed\""},
            {"level": "error", "msg": "control socket failed", "count": 1,
             "first": 1_796_694_600, "last": 1_796_694_600, "example": ""},
            {"level": "warn", "msg": "a untimed", "count": 1,
             "first": null, "last": null, "example": ""},
            {"level": "warn", "msg": "b untimed", "count": 1,
             "first": null, "last": null, "example": ""},
        ])
    );
    let text = stdout(&ssp(&["log", "errors", "--file", file.to_str().unwrap()]));
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 5, "{text}");
    assert!(
        lines[1].ends_with(r#"rule-set download failed  [tag=ads error="dns failed"]"#),
        "{text}"
    );
    assert!(lines[2].ends_with(" control socket failed"), "{text}");
    let ranged = analyse(&file, &["errors", "--since", "2026-12-08T01:00"]);
    assert_eq!(ranged["problems"][0]["count"], 3, "{ranged}");
    assert_eq!(ranged["problems"].as_array().unwrap().len(), 2, "{ranged}");

    // stdin, and an unreadable file.
    let mut child = Command::new(env!("CARGO_BIN_EXE_ssp"))
        .args(["log", "conns", "--failed", "--file", "-", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(ANALYSED.as_bytes())
        .unwrap();
    assert_eq!(ids(&json(&child.wait_with_output().unwrap())), [2]);
    fails(
        &["log", "errors", "--file", "/nonexistent/ssp.log"],
        "/nonexistent/ssp.log",
    );
    misused(
        &["log", "stats", "--every", "0s"],
        "whole number of seconds",
    );
    misused(
        &["log", "stats", "--every", "1500ms"],
        "whole number of seconds",
    );
    misused(&["log", "conns", "--since", "2026-03-00T00:00"], "UTC time");
    misused(&["log", "conns", "--since", "yesterday"], "UTC time");
    misused(&["log", "conns", "--since", "-1h"], "UTC time");
    misused(&["log", "top", "--udp", "--sort", "bytes"], "for TCP");
    misused(&["log", "top", "--udp", "--by", "end"], "for TCP");
    misused(&["log", "conns", "--udp", "--end", "eof"], "for TCP");
    let f = file.to_str().unwrap();
    assert_eq!(
        stdout(&ssp(&["log", "conns", "--id", "99", "--file", f])),
        "none of the 3 tcp closed records in range match\n"
    );
    let udp = stdout(&ssp(&["log", "top", "--udp", "--file", f]));
    assert!(
        udp.lines()
            .any(|l| l.starts_with("dns.test ") && l.ends_with(" -          -")),
        "{udp}"
    );
}

#[test]
fn log_analysis_reads_the_journal_through_journalctl() {
    let dir = scratch("log-journal");
    // What `journalctl --output json` prints: ssp's lines without time,
    // one that is not ssp's, and a message journald kept as bytes.
    let records = [
        r#"{"MESSAGE":"INFO tcp closed id=9 peer=192.0.2.1:1 target=a.test:443 rule=final action=direct up=1 down=2 duration_ms=3 end=eof","PRIORITY":"6","__REALTIME_TIMESTAMP":"1796691600000000"}"#,
        r#"{"MESSAGE":"Started ssp.service - Shadowsocks 2022 server.","PRIORITY":"6","__REALTIME_TIMESTAMP":"1796691600000001"}"#,
        r#"{"MESSAGE":[69,82,82,79,82,32,98,97,100,32,255],"PRIORITY":"3","__REALTIME_TIMESTAMP":"1796691600000002"}"#,
    ];
    fs::write(dir.join("records"), records.join("\n") + "\n").unwrap();
    let journalctl = dir.join("journalctl");
    fs::write(
        &journalctl,
        format!(
            // More on stderr than a pipe holds, before any record.
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{args}'\n\
             head -c 200000 /dev/zero | tr '\\0' w >&2\ncat '{records}'\n",
            args = dir.join("args").display(),
            records = dir.join("records").display()
        ),
    )
    .unwrap();
    fs::set_permissions(
        &journalctl,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_ssp"))
            .args(args)
            .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {}", stderr(&out));
        json(&out)
    };
    let conns = run(&[
        "log",
        "conns",
        "--unit",
        "ssp-test",
        "--since",
        "2026-12-08T01:00",
        "--json",
    ]);
    assert_eq!(conns["records"][0]["id"], 9, "{conns}");
    assert_eq!(conns["records"][0]["time"], 1_796_691_600, "{conns}");
    assert_eq!(
        read(&dir.join("args")),
        "--unit ssp-test --output json --all --no-pager --since=@1796691600\n"
    );
    let errors = run(&["log", "errors", "--json"]);
    assert_eq!(errors["problems"][0]["msg"], "bad \u{fffd}", "{errors}");
    assert_eq!(errors["problems"].as_array().unwrap().len(), 1, "{errors}");
    // The same records saved from another host.
    let saved = analyse(&dir.join("records"), &["conns"]);
    assert_eq!(saved["records"], conns["records"]);
}

#[test]
fn probe_and_doctor_go_through_the_running_server() {
    let dir = scratch("probe");
    let port = free_port();
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    let dns = dns_responder().to_string();
    fs::write(&file, config(port, "info", "").replace("127.0.0.1:9", &dns)).unwrap();
    fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || dir.join("control.sock").exists());

    let probed = json(&ssp(&["probe", "-c", cfg, "--target", &dns, "--json"]));
    for transport in ["tcp", "udp"] {
        assert_eq!(probed[transport]["ok"], true, "{probed}");
        assert_eq!(probed[transport]["addrs"], serde_json::json!(["192.0.2.1"]));
    }
    assert_eq!(probed["server"], format!("127.0.0.1:{port}"));
    let out = ssp(&["probe", "-c", cfg, "--target", &dns, "--udp"]);
    assert_eq!(
        stdout(&out)
            .lines()
            .skip(1)
            .map(|l| l.split(':').next().unwrap())
            .collect::<Vec<_>>(),
        ["tcp not probed", "udp ok"]
    );

    // A key the server does not know gets no answer at all.
    let wrong = dir.join("wrong.toml");
    fs::write(&wrong, read(&file).replace(PSK, "AAAAAAAAAAAAAAAAAAAAAA==")).unwrap();
    let out = ssp(&[
        "probe",
        "-c",
        wrong.to_str().unwrap(),
        "--target",
        &dns,
        "--timeout",
        "1",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let failed = json(&out);
    assert_eq!(failed["tcp"]["ok"], false);
    assert!(
        failed["udp"]["error"]
            .as_str()
            .unwrap()
            .contains("PSK that does not match"),
        "{failed}"
    );

    doctor_follows_the_running_server(&dir, &file);

    server.terminate();
    let out = ssp(&["doctor", "-c", cfg, "--no-probe"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("FAIL  server"), "{}", stdout(&out));
}

#[test]
fn doctor_checks_who_can_open_the_psk() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = scratch("doctor-psk");
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    let psk = |mode| {
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        let report = json(&ssp(&["doctor", "-c", cfg, "--no-probe", "--json"]));
        check_status(&report, "psk").unwrap()
    };
    fs::write(&file, config(free_port(), "info", "")).unwrap();
    assert_eq!(psk(0o600), "pass");
    assert_eq!(psk(0o640), "warn");
    assert_eq!(psk(0o620), "warn");
    let key = dir.join("psk");
    fs::write(
        &file,
        config(free_port(), "info", "").replace(&format!("psk = \"{PSK}\""), "psk_file = \"psk\""),
    )
    .unwrap();
    fs::write(&key, PSK).unwrap();
    for (mode, status) in [
        (0o600, "pass"),
        (0o400, "pass"),
        (0o640, "warn"),
        (0o604, "warn"),
    ] {
        fs::set_permissions(&key, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(psk(0o644), status, "{mode:o}");
    }
    // A missing key file stops the server too, whoever runs doctor.
    fs::remove_file(&key).unwrap();
    let out = ssp(&["doctor", "-c", cfg, "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let report = json(&out);
    assert_eq!(
        check_status(&report, "psk").as_deref(),
        Some("fail"),
        "{report}"
    );
    assert_eq!(
        check_status(&report, "probe").as_deref(),
        Some("skip"),
        "{report}"
    );
    // A non-regular psk_file (such as a FIFO) fails without hanging.
    let fifo = dir.join("fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        &file,
        config(free_port(), "info", "").replace(&format!("psk = \"{PSK}\""), "psk_file = \"fifo\""),
    )
    .unwrap();
    let out = ssp(&["doctor", "-c", cfg, "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let report = json(&out);
    assert_eq!(
        check_status(&report, "psk").as_deref(),
        Some("fail"),
        "{report}"
    );
    assert!(
        report.to_string().contains("not a regular file"),
        "{report}"
    );
    assert_eq!(
        check_status(&report, "probe").as_deref(),
        Some("skip"),
        "{report}"
    );
    let credential = "/run/credentials/ssp-test-none.service/psk";
    fs::write(
        &file,
        read(&file).replace(
            "psk_file = \"fifo\"",
            &format!("psk_file = \"{credential}\""),
        ),
    )
    .unwrap();
    let report = json(&ssp(&["doctor", "-c", cfg, "--no-probe", "--json"]));
    assert!(
        report.to_string().contains("only while the unit runs"),
        "{report}"
    );
    assert_eq!(check_status(&report, "psk").as_deref(), Some("skip"));
}

#[test]
fn probe_explains_a_silent_or_closing_server() {
    let dir = scratch("probe-fail");
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    fs::write(&file, config(free_port(), "info", "")).unwrap();
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closing = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closing_at = closing.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for stream in closing.incoming() {
            drop(stream);
        }
    });
    let error = |server: &str| {
        let out = ssp(&[
            "probe",
            "-c",
            cfg,
            "--tcp",
            "--server",
            server,
            "--timeout",
            "1",
            "--json",
        ]);
        assert_eq!(out.status.code(), Some(1));
        json(&out)["tcp"]["error"].as_str().unwrap().to_owned()
    };
    let said = error(&silent.local_addr().unwrap().to_string());
    assert!(said.starts_with("no reply within 1s"), "{said}");
    let text = stdout(&ssp(&[
        "probe",
        "-c",
        cfg,
        "--tcp",
        "--server",
        &closing_at,
        "--timeout",
        "1",
    ]));
    assert!(text.contains("\ntcp failed: "), "{text}");
    // A wildcard listen address is probed on loopback.
    for (listen, server) in [
        ("0.0.0.0:7", "127.0.0.1:7"),
        ("[::]:7", "[::1]:7"),
        ("192.0.2.7:7", "192.0.2.7:7"),
    ] {
        let listened = dir.join("listen.toml");
        fs::write(
            &listened,
            config(7, "info", "").replace("127.0.0.1:7", listen),
        )
        .unwrap();
        let listened = listened.to_str().unwrap();
        let out = ssp(&["probe", "-c", listened, "--tcp", "--timeout", "1", "--json"]);
        assert_eq!(json(&out)["server"], server, "{listen}");
    }
    let said = error(&closing_at);
    assert!(
        said.starts_with("the server closed the connection without a reply"),
        "{said}"
    );
}

#[test]
fn share_prints_a_sip002_link() {
    let dir = scratch("share");
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    fs::write(&file, config(8388, "info", "")).unwrap();
    misused(&["share", "-c", cfg], "--host");
    // The port defaults to the first listener's, whatever its address.
    fs::write(
        &file,
        config(8388, "info", "").replace("\"127.0.0.1:8388\"", "\"[::]:8389\", \"192.0.2.7:8390\""),
    )
    .unwrap();
    let listened = stdout(&ssp(&["share", "-c", cfg, "--host", "vpn.example"]));
    assert!(listened.contains("@vpn.example:8389"), "{listened}");
    fs::write(&file, config(0, "info", "")).unwrap();
    misused(
        &["share", "-c", cfg, "--host", "vpn.example"],
        "give --port",
    );
    fs::write(&file, config(8388, "info", "")).unwrap();
    misused(
        &["share", "-c", cfg, "--host", "fe80::1%eth0"],
        "neither an IP address nor a DNS name",
    );
    misused(
        &["share", "-c", cfg, "--host", "h.example", "--port", "0"],
        "--port",
    );
    misused(&["probe", "-c", cfg, "--name", "a b"], "not a host name");
    misused(
        // Checked before the configuration is read.
        &[
            "probe",
            "-c",
            "/nonexistent/ssp.toml",
            "--target",
            "[fe80::1%2]:53",
        ],
        "cannot carry the interface",
    );
    let hidden = stdout(&ssp(&["share", "-c", cfg, "--host", "203.0.113.5"]));
    assert!(
        hidden.starts_with(&format!("ss://{AES_128}:<hidden sha256:")),
        "{hidden}"
    );
    assert!(
        !hidden.contains(PSK) && !hidden.contains("MDEy"),
        "{hidden}"
    );
    let shared = json(&ssp(&[
        "share",
        "-c",
        cfg,
        "--host",
        "2001:db8::1",
        "--port",
        "443",
        "--tag",
        "a b",
        "--reveal",
        "--json",
    ]));
    assert_eq!(
        shared["url"],
        format!("ss://{AES_128}:MDEyMzQ1Njc4OWFiY2RlZg%3D%3D@[2001:db8::1]:443#a%20b")
    );
    assert_eq!(shared["revealed"], true);
}

/// Opens a UDP session with client session ID `session` to 127.0.0.1:9;
/// the socket keeps its address.
fn open_udp_session(port: u16, session: u64) -> UdpSocket {
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let psk = Psk::from_base64(Method::Aes128Gcm, PSK).unwrap();
    let target = SocketAddr::from(([127, 0, 0, 1], 9));
    let packet = seal_client_packet(
        &HeaderKey::new(&psk),
        &SessionKey::new(&psk, session),
        SeparateHeader {
            session_id: session,
            packet_id: 0,
        },
        &Address::Ip(target),
        0,
        b"x",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    client.send_to(&packet, ("127.0.0.1", port)).unwrap();
    client
}

// One server walked through every runtime command: starting one per
// command would cost more than the length.
#[allow(clippy::too_many_lines)]
#[test]
fn runtime_commands_ask_the_running_server() {
    let dir = scratch("runtime");
    let port = free_port();
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    fs::write(
        dir.join("local.json"),
        r#"{"version":3,"rules":[{"ip_cidr":"192.0.2.0/24"}]}"#,
    )
    .unwrap();
    let sets = "[[route.rules]]\nrule_set = \"local\"\naction = \"reject\"\n\
                [[route.rule_set]]\ntag = \"local\"\ntype = \"local\"\npath = \"local.json\"\n\
                [[route.rule_set]]\ntag = \"inl\"\ntype = \"inline\"\nrules = [{ domain = [\"a.test\"] }]\n";
    fs::write(&file, config(port, "info", sets)).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    let run = |args: &[&str]| {
        let mut all = args.to_vec();
        all.extend(["-c", cfg]);
        ssp(&all)
    };

    let status = json(&run(&["status", "--json"]));
    assert_eq!(status["pid"], server.id());
    assert_eq!(status["config"], cfg);
    assert_eq!(status["log_level"], "info");
    assert_eq!(status["reloads"]["count"], 0);
    assert_eq!(status["limits"]["max_connections"], 4096);
    assert!(status["rss_bytes"].as_u64().unwrap() > 0, "{status}");

    // Rule-sets: what each is, and a forced reread.
    let sets = json(&run(&["rule-set", "status", "--json"]));
    assert_eq!(sets["rule_sets"][0]["kind"], "local");
    assert_eq!(sets["rule_sets"][0]["rules"], 1);
    assert_eq!(sets["rule_sets"][1]["kind"], "inline");
    assert!(sets["rule_sets"][0]["loaded_at"].is_u64(), "{sets}");
    // A request refused for one tag starts no check of the others.
    fails(
        &["rule-set", "update", "local", "inl", "-c", cfg],
        "inline: nothing to update",
    );
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(25));
        let sets = json(&run(&["rule-set", "status", "--json"]));
        assert!(sets["rule_sets"][0]["checked_at"].is_null(), "{sets}");
    }
    assert_eq!(
        stdout(&run(&["rule-set", "update"])),
        "local updated rules=1 entries=1\n"
    );
    let sets = json(&run(&["rule-set", "status", "--json"]));
    assert_eq!(sets["rule_sets"][0]["last_result"], "updated");
    // A failed check is printed, and fails the command.
    let good = fs::read(dir.join("local.json")).unwrap();
    fs::write(dir.join("local.json"), "{").unwrap();
    let out = run(&["rule-set", "update", "local"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stdout(&out).starts_with("local failed rules=1 entries=1: "),
        "{}",
        stdout(&out)
    );
    fs::write(dir.join("local.json"), &good).unwrap();

    // A forced update answers with a check begun after it, not with one
    // already running: the poll is held reading a FIFO swapped in for the
    // file, and the update arrives meanwhile.
    let path = dir.join("local.json");
    let fifo = dir.join("fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    fs::rename(&fifo, &path).unwrap();
    // Opening the write end waits for the poll to open the read end; on a
    // thread, so that a poll that never comes fails the test, not hangs it.
    let (opened, writer) = std::sync::mpsc::channel();
    let fifo_path = path.clone();
    std::thread::spawn(move || {
        let _ = opened.send(fs::File::options().write(true).open(&fifo_path));
    });
    let mut writer = writer
        .recv_timeout(Duration::from_secs(10))
        .expect("the poll opens the FIFO")
        .unwrap();
    fs::write(dir.join("next.json"), &good).unwrap();
    fs::rename(dir.join("next.json"), &path).unwrap();
    // Requests are taken in the order they come: once a later one is
    // answered, the update has kicked.
    let mut update = std::os::unix::net::UnixStream::connect(dir.join("control.sock")).unwrap();
    std::io::Write::write_all(
        &mut update,
        b"{\"v\":1,\"op\":\"update-rule-sets\",\"tags\":[\"local\"]}\n",
    )
    .unwrap();
    assert!(run(&["rule-set", "status"]).status.success());
    std::io::Write::write_all(&mut writer, b"{").unwrap();
    drop(writer);
    let mut reply = String::new();
    std::io::Read::read_to_string(&mut update, &mut reply).unwrap();
    assert!(reply.contains(r#""result":"updated""#), "{reply}");
    fails(
        &["rule-set", "update", "inl", "-c", cfg],
        "inline: nothing to update",
    );
    fails(
        &["rule-set", "update", "nope", "-c", cfg],
        "no rule-set \"nope\"",
    );

    // DNS through the server: a literal answers itself; port 9 refuses.
    let answer = json(&run(&["dns", "lookup", "-4", "192.0.2.7", "--json"]));
    assert_eq!(answer["answers"][0]["addrs"][0], "192.0.2.7");
    assert_eq!(answer["answers"][0]["cache"], "miss");
    assert_eq!(answer["answers"].as_array().unwrap().len(), 1, "{answer}");
    let answer = json(&run(&["dns", "lookup", "-6", "192.0.2.7", "--json"]));
    assert_eq!(answer["answers"].as_array().unwrap().len(), 1, "{answer}");
    assert_eq!(answer["answers"][0]["family"], "ipv6", "{answer}");
    let out = run(&["dns", "lookup", "name.test"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out).lines().count(), 2, "{}", stdout(&out));
    assert!(
        stdout(&out).starts_with("A    dns failed (cache: miss)"),
        "{}",
        stdout(&out)
    );
    assert!(stdout(&run(&["dns", "flush"])).starts_with("flushed "));

    // A log level until the next reload.
    assert_eq!(
        stdout(&run(&["log", "level", "debug"])),
        "debug (configured info, until the next reload)\n"
    );
    assert_eq!(json(&run(&["status", "--json"]))["log_level"], "debug");
    misused(&["log", "level", "loud", "-c", cfg], "invalid value 'loud'");
    // Going quieter is logged too, before it takes effect.
    run(&["log", "level", "error"]);
    assert_eq!(
        read(&log).matches("log level changed").count(),
        2,
        "{}",
        read(&log)
    );
    assert_eq!(stdout(&run(&["reload"])), "reloaded\n");
    assert_eq!(stdout(&run(&["log", "level"])), "info\n");
    // Setting the level in force changes nothing, and logs nothing.
    run(&["log", "level", "info"]);
    assert_eq!(read(&log).matches("log level changed").count(), 2);
    let status = json(&run(&["status", "--json"]));
    assert_eq!(status["reloads"]["count"], 1);
    assert!(status["reloads"]["last_error"].is_null(), "{status}");

    // Tracing inside the server, with the rules in force.
    let traced = json(&run(&[
        "route",
        "trace",
        "--live",
        "--json",
        "192.0.2.1:80",
    ]));
    assert_eq!(traced["outcome"], "reject");
    assert_eq!(traced["steps"][0], "rules[0] reject default");
    misused(
        &["route", "trace", "-s", "x.sock", "192.0.2.1:80"],
        "add --live",
    );

    // Listing filters and closing by client.
    let _client = open_udp_session(port, 7);
    server.wait_until("the UDP session", || !stdout(&run(&["conns"])).is_empty());
    let count = |args: &[&str]| {
        let mut all = vec!["conns", "--json"];
        all.extend(args);
        json(&run(&all))["conns"].as_array().unwrap().len()
    };
    assert_eq!(count(&[]), 1);
    assert_eq!(count(&["--tcp"]), 0);
    assert_eq!(
        count(&["--udp", "--peer", "127.0.0.1", "--sort", "traffic"]),
        1
    );
    assert_eq!(count(&["--peer", "::ffff:127.0.0.1"]), 1);
    assert_eq!(count(&["--peer", "127.0.0.2"]), 0);
    assert_eq!(count(&["--target", "127.0.0.1:9"]), 1);
    assert_eq!(count(&["--limit", "0"]), 0);
    // A UDP session has no congestion control.
    assert_eq!(count(&["--cc", "reno"]), 0);
    misused(
        &["conns", "--tcp", "--udp", "-c", cfg],
        "cannot be used with",
    );
    misused(
        &["conns", "--cc", "bbr", "--udp", "-c", cfg],
        "cannot be used with",
    );
    let id = json(&run(&["conns", "--json"]))["conns"][0]["id"].clone();
    assert_eq!(
        stdout(&run(&["conns", "close", "--peer", "127.0.0.1"])),
        format!("closed {id}\n")
    );
    fails(
        &["conns", "close", "--peer", "127.0.0.1", "-c", cfg],
        "no connection from 127.0.0.1",
    );
    misused(
        &["conns", "close", "1", "--peer", "127.0.0.1", "-c", cfg],
        "cannot be used with",
    );
    server.terminate();
}

#[test]
fn run_serves_reloads_and_stops_on_sigterm() {
    let dir = scratch("run");
    let port = free_port();
    let file = dir.join("config.toml");
    let path = file.to_str().unwrap();
    let socket = dir.join("control.sock");
    let socket = socket.to_str().unwrap();
    fs::write(&file, config(port, "warn", "")).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || Path::new(socket).exists());

    let status = stdout(&ssp(&["status", "-c", path]));
    assert!(status.starts_with("version "), "{status}");
    assert!(
        status.contains("tcp open=0 accepted=0 rejected: none"),
        "{status}"
    );
    assert!(!status.contains("tcp cc"), "{status}");
    let status = json(&ssp(&["status", "-c", path, "--json"]));
    assert_eq!(status["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(status["listen"][0], format!("127.0.0.1:{port}"));
    assert_eq!(status["tcp"]["open"], 0);
    // Every reason, in a fixed order, zeros included.
    let reasons: Vec<&String> = status["tcp"]["rejected"]
        .as_object()
        .unwrap()
        .keys()
        .collect();
    assert_eq!(reasons.len(), 7, "{status}");
    assert!(!read(&log).contains("serving"), "info line at warn level");

    // A UDP session to list and close.
    let _client = open_udp_session(port, 5);
    let mut listing = String::new();
    server.wait_until("the UDP session", || {
        listing = stdout(&ssp(&["conns", "-s", socket]));
        !listing.is_empty()
    });
    assert!(listing.contains(" udp 127.0.0.1:"), "{listing}");
    assert!(listing.contains("-> 127.0.0.1:9 "), "{listing}");
    assert!(listing.contains(" session=0000000000000005"), "{listing}");
    let id = listing.split_whitespace().next().unwrap();
    let conns = json(&ssp(&["conns", "-s", socket, "--json"]));
    assert_eq!(conns["conns"][0]["id"].to_string(), id);
    assert_eq!(conns["conns"][0]["transport"], "udp");
    assert_eq!(
        stdout(&ssp(&["conns", "close", id, "-s", socket])),
        format!("closed {id}\n")
    );
    fails(
        &["conns", "close", id, "-s", socket],
        &format!("no connection {id}"),
    );
    // More IDs than one request holds go in batches; a repeat counts once.
    let ids: Vec<String> = (1_000_000..1_000_300_u64)
        .chain([1_000_000])
        .map(|id| id.to_string())
        .collect();
    let mut args = vec!["--json", "conns", "close", "-s", socket];
    args.extend(ids.iter().map(String::as_str));
    let out = ssp(&args);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    let error = &json(&out)["error"];
    assert_eq!(error["kind"], "failed", "{error}");
    assert_eq!(error["unknown"].as_array().unwrap().len(), 300, "{error}");
    assert_eq!(error["closed"], serde_json::json!([]), "{error}");

    fs::write(&file, config(port, "info", "")).unwrap();
    assert_eq!(stdout(&ssp(&["reload", "-c", path])), "reloaded\n");
    assert_eq!(
        json(&ssp(&["reload", "-c", path, "--json"]))["reloaded"],
        true
    );
    server.wait_until("the reload log line", || {
        read(&log).contains("configuration reloaded")
    });
    server.terminate();
    assert!(read(&log).contains("stopped"));
    assert!(!Path::new(socket).exists());
}

#[test]
fn under_journald_lines_carry_their_priority() {
    let dir = scratch("journal");
    let file = dir.join("config.toml");
    let path = file.to_str().unwrap();
    let remote = "cache_dir = \".\"\n[[route.rule_set]]\ntag = \"x\"\ntype = \"remote\"\n\
                  url = \"http://127.0.0.1:9/x.srs\"\n";
    fs::write(&file, config(free_port(), "info", remote)).unwrap();
    let (log, stream) = log_file(&dir);
    let mut server = Server::start(&file, &log, Some(&stream));
    server.wait_until("the serving line", || read(&log).contains("serving"));
    let socket = dir.join("control.sock");
    // No copy and no download: nothing was ever loaded.
    let sets = json(&ssp(&[
        "rule-set",
        "status",
        "--json",
        "-s",
        socket.to_str().unwrap(),
    ]));
    assert!(sets["rule_sets"][0]["loaded_at"].is_null(), "{sets}");
    // A syntax error spans several lines; the event stays one entry.
    fs::write(&file, "listen = [").unwrap();
    assert_eq!(
        ssp(&["reload", "-s", socket.to_str().unwrap()])
            .status
            .code(),
        Some(1)
    );
    server.wait_until("the reload error", || read(&log).contains("reload failed"));
    server.terminate();
    let text = read(&log);
    assert!(text.contains("<6>INFO serving listen="), "{text}");
    assert!(text.contains("<4>WARN rule-set \"x\""), "{text}");
    assert!(text.contains("<3>ERROR reload failed"), "{text}");
    // A set not downloaded yet is news, not a problem.
    assert!(
        text.contains("<6>INFO rule-set downloading; matching nothing until it arrives tag=x"),
        "{text}"
    );
    assert!(!text.contains("not downloaded"), "{text}");
    assert!(
        text.contains("<3>ERROR reload failed, keeping the running configuration error=\"parse: ")
            && text.contains("\\n1 | listen = [\\n"),
        "{text}"
    );
    // No timestamps: journald adds its own.
    assert!(text.lines().all(|line| line.starts_with('<')), "{text}");

    // `ssp check` runs as ExecStartPre; its warnings go to stdout.
    fs::write(&file, config(free_port(), "info", remote)).unwrap();
    fs::write(&log, "").unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_ssp"))
        .args(["check", "-c", path])
        .env("JOURNAL_STREAM", &stream)
        .stdout(fs::File::options().append(true).open(&log).unwrap())
        .status()
        .unwrap();
    assert!(status.success());
    let text = read(&log);
    assert!(text.starts_with("<4>warning: rule-set \"x\""), "{text}");
    assert!(text.ends_with("\nok\n"), "{text}");

    // Errors printed on the way out: every line of a multi-line one.
    fs::write(&file, "listen = [").unwrap();
    // Device and inode must both match: inherited by a child whose stderr
    // is another file on the same device, it names something else.
    let (dev, _) = stream.split_once(':').unwrap();
    let same_device = format!("{dev}:1");
    for (stream, prefixed) in [
        (stream.as_str(), true),
        (same_device.as_str(), false),
        ("1:1", false),
    ] {
        fs::write(&log, "").unwrap();
        let status = Command::new(env!("CARGO_BIN_EXE_ssp"))
            .args(["check", "-c", path])
            .env("JOURNAL_STREAM", stream)
            .stderr(fs::File::options().append(true).open(&log).unwrap())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(1));
        let text = read(&log);
        assert!(text.lines().count() > 1, "{text}");
        assert!(
            text.lines().all(|line| line.starts_with("<3>") == prefixed),
            "{stream}: {text}"
        );
    }
}

#[test]
fn rule_set_tools() {
    let dir = scratch("rule-set");
    let source = dir.join("set.json");
    fs::write(
        &source,
        r#"{"version":3,"rules":[{"domain_suffix":"example.com"},{"ip_cidr":"10.0.0.0/8"}]}"#,
    )
    .unwrap();
    let source = source.to_str().unwrap();
    let out = ssp(&["rule-set", "compile", source]);
    assert!(out.status.success(), "{}", stderr(&out));
    let binary = dir.join("set.srs");
    let binary = binary.to_str().unwrap();
    let decompiled = dir.join("back.json");
    let out = ssp(&[
        "rule-set",
        "decompile",
        "-o",
        decompiled.to_str().unwrap(),
        binary,
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        fs::read_to_string(&decompiled)
            .unwrap()
            .contains("example.com")
    );
    for (path, target, expected) in [
        (binary, "www.example.com", "match rules[0]"),
        (binary, "::ffff:10.1.2.3", "match rules[1]"),
        (source, "10.1.2.3", "match rules[1]"),
        (binary, "example.org", "no match"),
    ] {
        let out = ssp(&["rule-set", "match", path, target]);
        assert_eq!(stdout(&out).trim(), expected, "{path} {target}");
    }
    let out = ssp(&[
        "rule-set",
        "match",
        "-f",
        "binary",
        binary,
        "www.example.com",
    ]);
    assert_eq!(stdout(&out).trim(), "match rules[0]");
    fails(
        &["rule-set", "match", "-f", "source", binary, "a.com"],
        "rule-set JSON",
    );
    assert_eq!(
        json(&ssp(&[
            "rule-set",
            "match",
            binary,
            "www.example.com",
            "--json"
        ]))["matched"],
        serde_json::json!([0])
    );
    assert_eq!(
        json(&ssp(&[
            "rule-set",
            "match",
            binary,
            "example.org",
            "--json"
        ]))["matched"],
        serde_json::json!([])
    );
    misused(
        &["rule-set", "match", "-f", "text", binary, "a.com"],
        "invalid value 'text'",
    );
    misused(
        &["rule-set", "compile", "-f", "source", source],
        "unexpected argument '-f'",
    );
    misused(
        &["rule-set", "decompile", "-f", "binary", binary],
        "unexpected argument '-f'",
    );
    misused(
        &["rule-set", "match", "-o", "x", binary, "a.com"],
        "unexpected argument '-o'",
    );
    fails(
        &[
            "rule-set",
            "compile",
            &dir.join("missing.json").to_string_lossy(),
        ],
        "missing.json",
    );
}
