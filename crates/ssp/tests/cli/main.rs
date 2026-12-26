//! The `ssp` binary: commands, exit codes, and a server run from start to
//! SIGTERM.

#![expect(clippy::unwrap_used, reason = "a failure here fails the test")]
#![expect(
    clippy::too_many_lines,
    reason = "a test walks one scenario from start to end"
)]

mod commands;
#[path = "../common/mod.rs"]
mod common;
mod configuration;
mod diagnostics;
mod logs;
mod runtime;

use std::{
    fs,
    net::{SocketAddr, UdpSocket},
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

use crate::common::Scratch;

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
         [log]\nlevel = \"{level}\"\n[outbound]\nblock_private = false\n{extra}"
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
        Self::spawn(Command::new(env!("CARGO_BIN_EXE_ssp")), config, log, env)
    }

    /// `ssp run` with these limits on open files.
    fn start_with_open_files(config: &Path, log: &Path, soft: usize, hard: usize) -> Self {
        let mut shell = Command::new("sh");
        shell
            .arg("-c")
            .arg(format!(
                "ulimit -Sn {soft} && ulimit -Hn {hard} && exec \"$0\" \"$@\""
            ))
            .arg(env!("CARGO_BIN_EXE_ssp"));
        Self::spawn(shell, config, log, &[])
    }

    fn spawn(mut command: Command, config: &Path, log: &Path, env: &[(&str, &str)]) -> Self {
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

    /// `ssp run -c config.toml` in `dir`.
    fn start_in(dir: &Path, log: &Path) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_ssp"))
            .args(["run", "-c", "config.toml"])
            .current_dir(dir)
            .env_remove("JOURNAL_STREAM")
            .env_remove("NOTIFY_SOCKET")
            .stdout(Stdio::null())
            .stderr(fs::File::options().append(true).open(log).unwrap())
            .spawn()
            .unwrap();
        Self {
            child,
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
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "the server still runs after SIGTERM; its log:\n{}",
                self.read_log()
            );
            std::thread::sleep(Duration::from_millis(5));
        };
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

/// A DNS server on 127.0.0.1, TCP and UDP on one port, answering every
/// A query with 192.0.2.1.
fn dns_responder() -> SocketAddr {
    dns_responder_with(Duration::ZERO, true)
}

/// [`dns_responder`], its answers that much later, and without `edns` a format
/// error for a query that has it.
fn dns_responder_with(delay: Duration, edns: bool) -> SocketAddr {
    let answer = move |query: &[u8]| {
        std::thread::sleep(delay);
        // The question ends after the name's zero byte, type and class.
        let end = 12 + query[12..].iter().position(|&b| b == 0).unwrap() + 1 + 4;
        let mut reply = query[..end].to_vec();
        if !edns && query[11] != 0 {
            reply[2..12].copy_from_slice(&[0x81, 0x81, 0, 1, 0, 0, 0, 0, 0, 0]);
            return reply;
        }
        reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        reply.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        reply
    };
    let addr = SocketAddr::from(([127, 0, 0, 1], common::free_port()));
    let udp = UdpSocket::bind(addr).unwrap();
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
