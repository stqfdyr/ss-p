//! The `ssp` binary: commands, exit codes, and a server run from start to
//! SIGTERM.

#![allow(clippy::unwrap_used)]

use std::{
    fs,
    net::{SocketAddr, UdpSocket},
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::Mutex,
    time::{Duration, Instant},
};

use ss2022::{
    Address, Method, Psk,
    client::seal_client_packet,
    udp::{HeaderKey, SeparateHeader, SessionKey},
};

const PSK: &str = "MDEyMzQ1Njc4OWFiY2RlZg==";
const AES_128: &str = "2022-blake3-aes-128-gcm";
const AES_256: &str = "2022-blake3-aes-256-gcm";

fn ssp(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ssp"))
        .args(args)
        .env_remove("JOURNAL_STREAM")
        .output()
        .unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

/// Asserts `args` fails with exit code 1 and `error` on stderr.
fn fails(args: &[&str], error: &str) {
    let out = ssp(args);
    assert_eq!(out.status.code(), Some(1), "{args:?}");
    assert!(stderr(&out).contains(error), "{args:?}: {}", stderr(&out));
}

/// An empty directory for one test.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ssp-test-cli-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A port free for both TCP and UDP right now (the server binds both), and
/// not handed to another test in this process, whose server may not have
/// bound it yet.
fn free_port() -> u16 {
    static GIVEN: Mutex<Vec<u16>> = Mutex::new(Vec::new());
    loop {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        let mut given = GIVEN.lock().unwrap();
        if !given.contains(&port) && UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            given.push(port);
            return port;
        }
    }
}

fn config(port: u16, level: &str, extra: &str) -> String {
    format!(
        "listen = [\"127.0.0.1:{port}\"]\nmethod = \"{AES_128}\"\npsk = \"{PSK}\"\n\
         [control]\nsocket = \"control.sock\"\n[dns]\nservers = [\"127.0.0.1:9\"]\n\
         [log]\nlevel = \"{level}\"\n[route]\nblock_private = false\n{extra}"
    )
}

/// `ssp run`, killed if the test ends without stopping it.
struct Server(Child);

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
        Self(command.spawn().unwrap())
    }

    /// Sends SIGTERM and asserts a clean exit.
    fn terminate(mut self) {
        let pid = self.0.id().to_string();
        assert!(
            Command::new("kill")
                .args(["-TERM", &pid])
                .status()
                .unwrap()
                .success()
        );
        assert!(self.0.wait().unwrap().success());
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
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
    fails(&["generate"], "usage: ssp generate psk");
    fails(&["generate", "key"], "usage: ssp generate psk");
    fails(&["generate", "psk", "aes"], "unknown method \"aes\"");
    fails(
        &["generate", "psk", AES_128, AES_256],
        "unexpected argument",
    );
}

#[test]
fn usage_errors_exit_with_one() {
    let help = ssp(&[]);
    assert!(help.status.success());
    assert!(stdout(&help).contains("Usage:"));
    assert_eq!(stdout(&ssp(&["help"])), stdout(&help));
    assert_eq!(
        stdout(&ssp(&["version"])),
        format!("ssp {}\n", env!("CARGO_PKG_VERSION"))
    );
    fails(&["bogus"], "unknown command \"bogus\"");
    fails(&["check"], "missing -c <config.toml>");
    fails(&["check", "-x"], "-x");
    fails(&["status"], "give one of -c <config.toml> and -s <socket>");
    fails(
        &["status", "-s", "/nonexistent", "extra"],
        "unexpected arguments",
    );
    fails(
        &["conns", "close", "-s", "/nonexistent"],
        "unexpected arguments",
    );
    fails(
        &["conns", "shut", "5", "-s", "/nonexistent"],
        "unexpected arguments",
    );
}

#[test]
fn route_trace_arguments() {
    let dir = scratch("route-trace");
    let path = dir.join("c.toml");
    fs::write(&path, config(free_port(), "info", "")).unwrap();
    let cfg = path.to_str().unwrap();
    let usage = "usage: ssp route trace";
    fails(&["route"], usage);
    fails(&["route", "bogus", "-c", cfg, "192.0.2.1:80"], usage);
    fails(&["route", "trace", "-c", cfg], usage);
    fails(&["route", "trace", "192.0.2.1:80"], usage);
    fails(
        &["route", "trace", "-c", cfg, "192.0.2.1:80", "192.0.2.2:80"],
        "192.0.2.2:80",
    );
    let out = ssp(&["route", "trace", "-c", cfg, "--udp", "192.0.2.1:80"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("   send to 192.0.2.1:80 "),
        "{}",
        stdout(&out)
    );
    fs::remove_dir_all(dir).unwrap();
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
    fs::write(&file, "listen = [").unwrap();
    fails(&["check", "-c", path], "parse");
    fs::remove_dir_all(&dir).unwrap();
}

/// Datagrams the server sends to `NOTIFY_SOCKET`, in order.
fn notifications(socket: &std::os::unix::net::UnixDatagram, count: usize) -> Vec<String> {
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut buf = [0u8; 256];
    (0..count)
        .map(|_| {
            let n = socket.recv(&mut buf).unwrap();
            String::from_utf8(buf[..n].to_vec()).unwrap()
        })
        .collect()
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
    for (socket, value) in [
        (&by_path, path.to_str().unwrap().to_owned()),
        (&by_name, format!("@{abstract_name}")),
    ] {
        let server = Server::start_with_env(&file, &log, &[("NOTIFY_SOCKET", &value)]);
        assert_eq!(notifications(socket, 1), ["READY=1"]);
        let pid = server.0.id().to_string();
        assert!(
            Command::new("kill")
                .args(["-HUP", &pid])
                .status()
                .unwrap()
                .success()
        );
        let reload = notifications(socket, 2);
        let usec = reload[0]
            .strip_prefix("RELOADING=1\nMONOTONIC_USEC=")
            .unwrap();
        assert!(usec.parse::<u64>().unwrap() > 0, "{}", reload[0]);
        assert_eq!(reload[1], "READY=1");
        server.terminate();
        assert_eq!(notifications(socket, 1), ["STOPPING=1"]);
    }
    let log = read(&log);
    assert_eq!(log.matches("configuration reloaded").count(), 2, "{log}");
    fs::remove_dir_all(&dir).unwrap();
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
    fails(&["format"], "usage");
    fs::remove_dir_all(&dir).unwrap();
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
    let server = Server::start(&file, &log, None);
    wait_for("the control socket", || Path::new(socket).exists());

    let status = stdout(&ssp(&["status", "-c", path]));
    assert!(status.starts_with("version "), "{status}");
    assert!(status.contains("tcp open=0 accepted=0"), "{status}");
    assert!(!read(&log).contains("serving"), "info line at warn level");

    // A UDP session to list and close.
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let psk = Psk::from_base64(Method::Aes128Gcm, PSK).unwrap();
    let target = SocketAddr::from(([127, 0, 0, 1], 9));
    let packet = seal_client_packet(
        &HeaderKey::new(&psk),
        &SessionKey::new(&psk, 5),
        SeparateHeader {
            session_id: 5,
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
    let mut listing = String::new();
    wait_for("the UDP session", || {
        listing = stdout(&ssp(&["conns", "-s", socket]));
        !listing.is_empty()
    });
    let id = listing.split_whitespace().next().unwrap();
    assert_eq!(
        stdout(&ssp(&["conns", "close", id, "-s", socket])),
        "closed\n"
    );
    fails(&["conns", "close", id, "-s", socket], "no connection");

    fs::write(&file, config(port, "info", "")).unwrap();
    assert_eq!(stdout(&ssp(&["reload", "-c", path])), "reloaded\n");
    wait_for("the reload log line", || {
        read(&log).contains("configuration reloaded")
    });
    server.terminate();
    assert!(read(&log).contains("stopped"));
    assert!(!Path::new(socket).exists());
    fs::remove_dir_all(&dir).unwrap();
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
    let server = Server::start(&file, &log, Some(&stream));
    wait_for("the serving line", || read(&log).contains("serving"));
    // A syntax error spans several lines; each is a journal entry.
    fs::write(&file, "listen = [").unwrap();
    let socket = dir.join("control.sock");
    assert_eq!(
        ssp(&["reload", "-s", socket.to_str().unwrap()])
            .status
            .code(),
        Some(1)
    );
    wait_for("the reload error", || read(&log).contains("reload failed"));
    server.terminate();
    let text = read(&log);
    assert!(text.contains("<6> INFO serving"), "{text}");
    assert!(text.contains("<4> WARN rule-set \"x\""), "{text}");
    assert!(text.contains("<3>ERROR reload failed"), "{text}");
    assert!(text.contains("<3>1 | listen = ["), "{text}");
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
    fs::remove_dir_all(&dir).unwrap();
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
    fails(
        &["rule-set", "match", "-f", "text", binary, "a.com"],
        "unknown rule-set format",
    );
    fails(&["rule-set", "compile", "-f", "source", source], "usage");
    fails(&["rule-set", "decompile", "-f", "binary", binary], "usage");
    fails(&["rule-set", "match", "-o", "x", binary, "a.com"], "usage");
    fails(
        &[
            "rule-set",
            "compile",
            &dir.join("missing.json").to_string_lossy(),
        ],
        "missing.json",
    );
    fs::remove_dir_all(&dir).unwrap();
}
