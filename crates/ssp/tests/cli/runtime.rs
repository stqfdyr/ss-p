//! `ssp run` and the commands that ask the running server.

use std::{
    fs,
    io::{ErrorKind, Read as _, Write as _},
    net::{TcpListener, TcpStream, UdpSocket},
    os::unix::fs::FileExt as _,
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use base64::Engine as _;
use ss2022::{
    Address, Method, Psk, Salt,
    client::{RequestSealer, seal_client_packet},
    udp::{HeaderKey, SeparateHeader, SessionKey},
};

use crate::{
    PSK, Server,
    common::{free_port, now},
    config, dns_responder, fails, json, log_file, misused, read, read_log, scratch, ssp, stderr,
    stdout, try_notification,
};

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
        let reply = serde_json::json!({"v": 4, "ok": {"closed": ids, "unknown": []}});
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

    // No server from the start: nothing was done, so nothing is listed.
    let out = ssp(&args);
    let error = &json(&out)["error"];
    assert_eq!(out.status.code(), Some(3), "{error}");
    assert_eq!(error["pending"].as_array().unwrap().len(), 200, "{error}");
    let message = error["message"].as_str().unwrap();
    assert!(!message.contains("not sent"), "{error}");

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
    let (out, server) = run(Some("{\"v\":4,\"error\":\"bad request\"}\n"));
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

/// Opening a FIFO nobody writes to waits, as a dead network mount does.
#[test]
fn a_reload_that_hangs_reading_its_file_does_not_delay_stopping() {
    let dir = scratch("hanging-reload");
    let file = dir.join("config.toml");
    fs::write(&file, config(free_port(), "info", "")).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    fs::remove_file(&file).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(&file)
            .status()
            .unwrap()
            .success()
    );
    let hangup = ["-HUP", &server.id().to_string()];
    assert!(
        Command::new("kill")
            .args(hangup)
            .status()
            .unwrap()
            .success()
    );
    server.wait_until("the reload", || read(&log).contains("SIGHUP: reloading"));
    server.terminate();
    assert!(read(&log).contains("stopped"), "{}", read(&log));
}

/// Opens a UDP session with client session ID `session` to 127.0.0.1:9;
/// the socket keeps its address.
fn open_udp_session(port: u16, session: u64) -> UdpSocket {
    open_udp_session_to(&Address::Ip(([127, 0, 0, 1], 9).into()), port, session)
}

/// The same to `target`.
fn open_udp_session_to(target: &Address<'_>, port: u16, session: u64) -> UdpSocket {
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    send_udp(&client, target, port, session, 0);
    client
}

/// Packet `id` of such a session.
fn send_udp(client: &UdpSocket, target: &Address<'_>, port: u16, session: u64, id: u64) {
    let psk = Psk::from_base64(Method::Aes128Gcm, PSK).unwrap();
    let packet = seal_client_packet(
        &HeaderKey::new(&psk),
        &SessionKey::new(&psk, session),
        SeparateHeader {
            session_id: session,
            packet_id: id,
        },
        target,
        0,
        b"x",
        now(),
    );
    client.send_to(&packet, ("127.0.0.1", port)).unwrap();
}

/// It reads the file again by the path it was given: its directory may have
/// moved since, or have a parent closed to it.
#[test]
fn a_server_given_a_relative_path_reloads_by_it() {
    let dir = scratch("relative");
    let (before, after) = (dir.join("before"), dir.join("after"));
    fs::create_dir(&before).unwrap();
    fs::write(before.join("config.toml"), config(free_port(), "info", "")).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start_in(&before, &log);
    server.wait_until("the control socket", || {
        before.join("control.sock").exists()
    });
    fs::rename(&before, &after).unwrap();
    let file = after.join("config.toml");
    let cfg = file.to_str().unwrap();
    let out = ssp(&["reload", "-c", cfg]);
    assert!(out.status.success(), "{}", stderr(&out));
    let status = json(&ssp(&["status", "-c", cfg, "--json"]));
    assert_eq!(status["config"], cfg);
}

// One server walked through every runtime command: starting one per
// command would cost more than the length.
#[test]
fn runtime_commands_ask_the_running_server() {
    let dir = scratch("runtime");
    let port = free_port();
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    fs::write(&file, config(port, "info", "")).unwrap();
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
    assert_eq!(read(&log).matches("log level changed").count(), 1);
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
    assert_eq!(count(&["--limit", "1"]), 1);
    misused(&["conns", "--limit", "0", "-c", cfg], "non-zero");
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

/// Of several IDs, those that were there are named, if any were.
#[test]
fn conns_close_tells_the_missing_from_the_closed() {
    let dir = scratch("close-missing");
    let port = free_port();
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    fs::write(&file, config(port, "info", "")).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    let _client = open_udp_session(port, 8);
    let mut listing = String::new();
    server.wait_until("the UDP session", || {
        listing = stdout(&ssp(&["conns", "-c", cfg]));
        !listing.is_empty()
    });
    let id = listing.split_whitespace().next().unwrap();
    let close = || {
        let out = ssp(&["conns", "close", id, "999999", "-c", cfg]);
        assert_eq!(out.status.code(), Some(1));
        stderr(&out)
    };
    assert_eq!(close(), format!("ssp: no connection 999999; closed {id}\n"));
    assert_eq!(close(), format!("ssp: no connection {id} 999999\n"));
    server.terminate();
}

/// A session open at shutdown is recorded as stopped, not as ended by its
/// listener closing.
#[test]
fn sessions_open_at_shutdown_are_recorded_as_stopped() {
    let dir = scratch("stop-sessions");
    let port = free_port();
    let file = dir.join("config.toml");
    let text = config(port, "info", "").replace("[log]\n", "[log]\naccess = true\n");
    fs::write(&file, text).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    let _client = open_udp_session(port, 9);
    server.wait_until("the UDP session", || read(&log).contains("udp routed"));
    server.terminate();
    let text = read(&log);
    let closed: Vec<_> = text.lines().filter(|l| l.contains("udp closed")).collect();
    assert_eq!(closed.len(), 1, "{text}");
    assert!(closed[0].contains("end=stopped"), "{}", closed[0]);
    let stats: Vec<_> = text.lines().filter(|l| l.contains("INFO stats")).collect();
    assert_eq!(stats.len(), 1, "{text}");
    assert!(stats[0].contains(" udp_open=0 udp_new=1 "), "{}", stats[0]);
}

#[test]
fn run_raises_the_open_files_limit_and_says_when_it_stays_short() {
    // What the default [limits] can take: two per TCP connection, one per
    // UDP session; the listeners and the control socket; and the DNS queries of
    // two resolvers and the rest.
    let tcp = 2 * 4096 + 2 + 2 * 256 + 64;
    let both = tcp + 4096 + 1;
    let tcp_only = "[udp]\nenabled = false\n";
    for (needed, hard, more) in [
        (both, both, ""),
        (both, both - 1, ""),
        (tcp, tcp, tcp_only),
        (tcp, tcp - 1, tcp_only),
    ] {
        let dir = scratch(&format!("open-files-{hard}"));
        let file = dir.join("config.toml");
        fs::write(&file, config(free_port(), "warn", more)).unwrap();
        let (log, _) = log_file(&dir);
        let mut server = Server::start_with_open_files(&file, &log, 256, hard);
        // The control socket is there before the limit is checked.
        let path = file.to_str().unwrap();
        server.wait_until("an answer", || {
            ssp(&["status", "-c", path]).status.success()
        });
        let limits = read(Path::new(&format!("/proc/{}/limits", server.id())));
        let line = limits.lines().find(|l| l.starts_with("Max open files"));
        let soft = line.unwrap().split_whitespace().nth(3).unwrap();
        assert_eq!(soft, hard.to_string());
        server.terminate();
        let text = read(&log);
        let warning = format!("limit={hard} needed={needed}");
        assert_eq!(text.contains(&warning), hard < needed, "{text}");
        assert_eq!(text.contains("open files"), hard < needed, "{text}");
    }
}

/// Peers without the key that come back as soon as they are evicted.
struct Peers {
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Peers {
    fn start(port: u16, count: usize) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let threads = (0..count)
            .map(|_| {
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
                            continue;
                        };
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
                        let _ = stream.write_all(b"x");
                        while !stop.load(Ordering::Relaxed)
                            && stream.read(&mut [0]).is_err_and(|e| {
                                matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
                            })
                        {}
                    }
                })
            })
            .collect();
        Self { stop, threads }
    }

    fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads {
            thread.join().unwrap();
        }
    }
}

/// A connection through the server at `port` to `target`, both ends of it.
/// `id` makes its salt.
fn open_connection(port: u16, psk: &Psk, id: u8, target: &TcpListener) -> [TcpStream; 2] {
    let addr = Address::Ip(target.local_addr().unwrap());
    let mut request = Vec::new();
    RequestSealer::new(psk, Salt::new(&[id; 32][..psk.method().salt_len()]))
        .seal_head(&addr, 0, b"x", now(), &mut request)
        .unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.write_all(&request).unwrap();
    target.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let upstream = loop {
        match target.accept() {
            Ok((upstream, _)) => break upstream,
            Err(e) => assert!(Instant::now() < deadline, "connection {id}: {e}"),
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    [stream, upstream]
}

/// Sets the limit on open files of a running server.
fn limit_open_files(server: &Server, soft: usize, hard: usize) {
    let status = Command::new("prlimit")
        .arg(format!("--pid={}", server.id()))
        .arg(format!("--nofile={soft}:{hard}"))
        .status();
    assert!(status.unwrap().success());
}

fn open_files(server: &Server) -> usize {
    let files = fs::read_dir(format!("/proc/{}/fd", server.id()));
    files.unwrap().count()
}

/// `open_files` once it has kept still for a while: neither starting up nor
/// done with a control client yet, the server has more or fewer to come.
fn settled_open_files(server: &Server) -> usize {
    let mut last = (open_files(server), Instant::now());
    while last.1.elapsed() < Duration::from_millis(100) {
        std::thread::sleep(Duration::from_millis(5));
        let now = open_files(server);
        if now != last.0 {
            last = (now, Instant::now());
        }
    }
    last.0
}

/// Peers without the key take every descriptor long before the connection
/// limit: they must still make way for a user, the last there is room for too.
#[test]
fn unauthenticated_connections_make_way_when_descriptors_run_out() {
    let dir = scratch("open-files-taken");
    let file = dir.join("config.toml");
    let path = file.to_str().unwrap();
    let dns = dns_responder().to_string();
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let psk = Psk::from_base64(Method::Aes128Gcm, PSK).unwrap();
    // Over TCP and UDP: descriptors are left for the destinations of both.
    // A reload finds fewer when it adds addresses or the limit is lower now.
    for (limit, users, protocol, reload) in [
        (48, 0, None, None),
        (64, 22, Some("--tcp"), None),
        (128, 42, Some("--tcp"), Some((10, 128))),
        (1024, 52, Some("--tcp"), Some((0, 128))),
    ] {
        let port = free_port();
        fs::write(&file, config(port, "warn", "")).unwrap();
        let (log, _) = log_file(&dir);
        let mut server = Server::start_with_open_files(&file, &log, limit, limit);
        server.wait_until("the control socket", || dir.join("control.sock").exists());
        let users: Vec<_> = (0..users)
            .map(|id| open_connection(port, &psk, id, &target))
            .collect();
        if let Some((added, limit)) = reload {
            limit_open_files(&server, limit, limit);
            let first = format!("\"127.0.0.1:{port}\"");
            let more = (2..2 + added).map(|host| format!("\"127.0.0.{host}:{port}\""));
            let all: Vec<_> = std::iter::once(first.clone()).chain(more).collect();
            let text = config(port, "warn", "").replace(&first, &all.join(", "));
            fs::write(&file, text).unwrap();
            assert_eq!(stdout(&ssp(&["reload", "-c", path])), "reloaded\n");
        }
        let peers = Peers::start(port, 60);
        let failed: Vec<_> = (0..10)
            .map(|_| {
                let probe = ["probe", "-c", path, "--target", &dns];
                ssp(&Vec::from_iter(probe.into_iter().chain(protocol)))
            })
            .filter(|out| !out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
            .collect();
        peers.stop();
        drop(users);
        assert!(
            failed.is_empty(),
            "{limit}: {failed:?}: {}",
            server.read_log()
        );
        server.terminate();
    }
}

/// A session outlives its outbound socket by a minute or so: what counts
/// against the limit is the socket.
#[test]
fn sessions_without_a_socket_leave_room_for_connections() {
    let dir = scratch("open-files-sessions");
    let file = dir.join("config.toml");
    let text = config(free_port(), "warn", "[udp]\ntimeout = \"1s\"\n");
    fs::write(&file, text).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start_with_open_files(&file, &log, 128, 128);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    let dns = dns_responder().to_string();
    let path = file.to_str().unwrap();
    let probe = |protocol: &str| {
        let out = ssp(&["probe", "-c", path, "--target", &dns, protocol]);
        assert!(out.status.success(), "{}", stdout(&out));
    };
    let files = format!("/proc/{}/fd", server.id());
    for _ in 0..2 {
        for _ in 0..70 {
            probe("--udp");
        }
        server.wait_until("the outbound sockets to close", || {
            fs::read_dir(&files).unwrap().count() < 20
        });
    }
    let status = json(&ssp(&["status", "-c", path, "--json"]));
    assert_eq!(status["udp"]["sessions"], 140, "{status}");
    probe("--tcp");
    server.terminate();
}

/// Listeners alone can take more descriptors than the soft limit.
#[test]
fn run_binds_more_addresses_than_the_soft_limit_allows() {
    let dir = scratch("open-files-listeners");
    let file = dir.join("config.toml");
    let port = free_port();
    let addrs: Vec<_> = (1..=40)
        .map(|host| format!("\"127.0.0.{host}:{port}\""))
        .collect();
    let text = config(port, "warn", "").replace(&addrs[0], &addrs.join(", "));
    fs::write(&file, text).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start_with_open_files(&file, &log, 64, 1024);
    let path = file.to_str().unwrap();
    server.wait_until("an answer", || {
        ssp(&["status", "-c", path]).status.success()
    });
    server.terminate();
}

/// As at startup, the limit goes up before the new addresses are bound.
#[test]
fn a_reload_binds_more_addresses_than_the_limit_so_far_allows() {
    let dir = scratch("open-files-more-listeners");
    let file = dir.join("config.toml");
    let port = free_port();
    fs::write(&file, config(port, "warn", "")).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start_with_open_files(&file, &log, 64, 1024);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    // It raised the soft limit itself, and has to again.
    limit_open_files(&server, 64, 1024);
    let addrs: Vec<_> = (1..=40)
        .map(|host| format!("\"127.0.0.{host}:{port}\""))
        .collect();
    let text = config(port, "warn", "").replace(&addrs[0], &addrs.join(", "));
    fs::write(&file, text).unwrap();
    let out = ssp(&["reload", "-c", file.to_str().unwrap()]);
    assert_eq!(stdout(&out), "reloaded\n", "{}", stderr(&out));
    server.terminate();
}

/// Peers without the key that keep quiet, more than the limit allows once it is
/// lower: all that are too many go at once, not one by one as users come.
#[test]
fn a_reload_that_finds_a_lower_limit_evicts_down_to_it() {
    let dir = scratch("open-files-lowered");
    let file = dir.join("config.toml");
    let port = free_port();
    fs::write(&file, config(port, "warn", "")).unwrap();
    let path = file.to_str().unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start_with_open_files(&file, &log, 1024, 1024);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    let quiet: Vec<_> = (0..400)
        .map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap())
        .collect();
    while open_files(&server) < 400 {
        std::thread::sleep(Duration::from_millis(1));
    }
    limit_open_files(&server, 128, 128);
    assert_eq!(stdout(&ssp(&["reload", "-c", path])), "reloaded\n");
    assert!(open_files(&server) < 128, "{}", open_files(&server));
    let dns = dns_responder().to_string();
    let out = ssp(&["probe", "-c", path, "--target", &dns]);
    assert!(out.status.success(), "{}", stdout(&out));
    drop(quiet);
    server.terminate();
}

/// The same where the newest hold the lowest descriptors, the only ones that can
/// be opened again: the file is read once every connection that goes has gone.
#[test]
fn a_reload_reads_its_file_once_the_evicted_have_gone() {
    let dir = scratch("open-files-reused");
    let file = dir.join("config.toml");
    let port = free_port();
    fs::write(&file, config(port, "info", "")).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start_with_open_files(&file, &log, 1024, 1024);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    let connect = |server: &Server, count: usize| {
        let before = settled_open_files(server);
        let quiet: Vec<_> = (0..count)
            .map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap())
            .collect();
        while open_files(server) < before + count {
            std::thread::sleep(Duration::from_millis(1));
        }
        quiet
    };
    let first = connect(&server, 130);
    let _oldest = connect(&server, 300);
    let before = settled_open_files(&server);
    drop(first);
    while open_files(&server) > before - 130 {
        std::thread::sleep(Duration::from_millis(1));
    }
    let _newest = connect(&server, 130);
    limit_open_files(&server, 128, 128);
    let hangup = ["-HUP", &server.id().to_string()];
    assert!(
        Command::new("kill")
            .args(hangup)
            .status()
            .unwrap()
            .success()
    );
    server.wait_until("the end of the reload", || {
        let text = read(&log);
        text.contains("configuration reloaded") || text.contains("reload failed")
    });
    let text = read(&log);
    assert!(text.contains("configuration reloaded"), "{text}");
    server.terminate();
}

/// `ssp run` with `left` descriptors to go, the others held by peers without the
/// key. The limit was lowered behind its back, so that its count has room.
fn crowded(file: &Path, port: u16, left: usize) -> (Server, Vec<TcpStream>) {
    let dir = file.parent().unwrap();
    let (log, _) = log_file(dir);
    let mut server = Server::start_with_open_files(file, &log, 1024, 1024);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    let before = settled_open_files(&server);
    let quiet = (0..20)
        .map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap())
        .collect();
    while open_files(&server) < before + 20 {
        std::thread::sleep(Duration::from_millis(1));
    }
    // New descriptors take the lowest free numbers, all below the limit. Not
    // every one the server was started with need be low.
    let taken = |n: usize| Path::new(&format!("/proc/{}/fd/{n}", server.id())).is_symlink();
    let limit = (0..).filter(|n| !taken(*n)).nth(left).unwrap();
    limit_open_files(&server, limit, limit);
    (server, quiet)
}

#[test]
fn unauthenticated_connections_make_way_where_the_count_is_wrong() {
    let dir = scratch("open-files-miscounted");
    let file = dir.join("config.toml");
    let port = free_port();
    fs::write(&file, config(port, "warn", "")).unwrap();
    let path = file.to_str().unwrap();
    let dns = dns_responder().to_string();
    // What is left for a user: of the two it takes over TCP, one or none; over
    // UDP none, so that its first datagram is lost.
    for (left, tries) in [
        (1, [("--tcp", true)].as_slice()),
        (0, &[("--udp", false), ("--udp", true)]),
    ] {
        let (server, quiet) = crowded(&file, port, left);
        for &(protocol, works) in tries {
            let probe = [
                "probe",
                "-c",
                path,
                "--timeout",
                "2",
                "--target",
                &dns,
                protocol,
            ];
            assert_eq!(
                ssp(&probe).status.success(),
                works,
                "{protocol}, {left} left: {}",
                server.read_log()
            );
        }
        drop(quiet);
        server.terminate();
    }
}

/// Open sessions go by the cache: after a flush they look up again a name that
/// had no address they may send to.
#[test]
fn a_flush_has_sessions_look_names_up_again() {
    let dir = scratch("flush-sessions");
    let file = dir.join("config.toml");
    let port = free_port();
    let config = config(port, "warn", "")
        .replace("127.0.0.1:9", &dns_responder().to_string())
        .replace("block_private = false", "block_private = true");
    fs::write(&file, config).unwrap();
    let path = file.to_str().unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    let refused =
        || json(&ssp(&["status", "-c", path, "--json"]))["udp"]["unreached"]["private"].clone();
    let target = Address::Domain("a.test", 53);
    let client = open_udp_session_to(&target, port, 1);
    server.wait_until("the first lookup", || refused() == 1);
    assert!(ssp(&["dns", "flush", "-c", path]).status.success());
    let mut id = 0;
    server.wait_until("the second lookup", || {
        id += 1;
        send_udp(&client, &target, port, 1, id);
        refused() == 2
    });
    server.terminate();
}

/// A name's address is asked for from a socket too, and no connection comes in
/// that would have made room: the client's first datagram is lost, as above.
#[test]
fn unauthenticated_connections_make_way_for_a_lookup() {
    let dir = scratch("open-files-lookup");
    let file = dir.join("config.toml");
    let port = free_port();
    let dns = dns_responder();
    let config = config(port, "warn", "")
        .replace("127.0.0.1:9", &dns.to_string())
        // For the address found to end it there.
        .replace("block_private = false", "block_private = true");
    fs::write(&file, config).unwrap();
    let path = file.to_str().unwrap();
    let (server, quiet) = crowded(&file, port, 0);
    let target = Address::Domain("a.test", 53);
    let _lost = open_udp_session_to(&target, port, 1);
    std::thread::sleep(Duration::from_millis(250));
    let _found = open_udp_session_to(&target, port, 2);
    // Asking the server would make room as well, so not before it is done.
    std::thread::sleep(Duration::from_millis(250));
    let status = json(&ssp(&["status", "-c", path, "--json"]));
    let unreached = &status["udp"]["unreached"];
    assert_eq!(
        (&unreached["dns"], &unreached["private"]),
        (&1.into(), &1.into()),
        "{}",
        server.read_log()
    );
    drop(quiet);
    server.terminate();
}

/// Peers without the key that keep quiet leave UDP sessions their descriptors,
/// though none of them comes in while those open.
#[test]
fn unauthenticated_connections_make_way_for_udp_sessions() {
    let dir = scratch("open-files-udp");
    let file = dir.join("config.toml");
    let port = free_port();
    fs::write(&file, config(port, "warn", "")).unwrap();
    let path = file.to_str().unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start_with_open_files(&file, &log, 128, 128);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    let quiet: Vec<_> = (0..60)
        .map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap())
        .collect();
    let dns = dns_responder().to_string();
    let failed: Vec<_> = (0..90)
        .filter(|_| {
            let out = ssp(&["probe", "-c", path, "--target", &dns, "--udp"]);
            !out.status.success()
        })
        .collect();
    assert_eq!(failed, Vec::<i32>::new(), "{}", server.read_log());
    drop(quiet);
    server.terminate();
}

#[test]
fn a_reload_says_when_open_files_fall_short_of_what_it_changed() {
    let dir = scratch("open-files-reload");
    let file = dir.join("config.toml");
    let port = free_port();
    let tcp_only = "[udp]\nenabled = false\n";
    fs::write(&file, config(port, "warn", tcp_only)).unwrap();
    let (log, _) = log_file(&dir);
    let others = 2 + 2 * 256 + 64;
    let hard = 2 * 4096 + others;
    let mut server = Server::start_with_open_files(&file, &log, 256, hard);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    let path = file.to_str().unwrap();
    for (more, needed) in [
        ("", hard + 4096 + 1),
        (
            "[limits]\nmax_connections = 5000\n",
            2 * 5000 + 4096 + 1 + others,
        ),
    ] {
        fs::write(&file, config(port, "warn", more)).unwrap();
        assert_eq!(stdout(&ssp(&["reload", "-c", path])), "reloaded\n");
        let text = read(&log);
        let warning = format!("limit={hard} needed={needed}");
        assert_eq!(text.matches(&warning).count(), 1, "{text}");
    }
    // A lower limit, but enough for the configuration that comes with it.
    limit_open_files(&server, 600, 600);
    let before = read(&log);
    let fitting = "[udp]\nenabled = false\n[limits]\nmax_connections = 10\n";
    fs::write(&file, config(port, "warn", fitting)).unwrap();
    assert_eq!(stdout(&ssp(&["reload", "-c", path])), "reloaded\n");
    assert_eq!(read(&log), before);
    // The same configuration, but a lower limit.
    limit_open_files(&server, 256, 256);
    for _ in 0..2 {
        assert_eq!(stdout(&ssp(&["reload", "-c", path])), "reloaded\n");
        let text = read(&log);
        assert_eq!(text.matches("limit=256 needed=").count(), 1, "{text}");
    }
    server.terminate();
}

/// How often `needle` is in the memory process `pid` can write to.
fn copies_in_memory(pid: u32, needle: &[u8]) -> usize {
    // A mapping gone since it was listed cannot be read, nor what was in it that
    // is still there: then all over.
    let counted = (0..100).find_map(|_| count_in_memory(pid, needle).ok());
    counted.expect("mappings that stay for as long as it takes to read them")
}

fn count_in_memory(pid: u32, needle: &[u8]) -> std::io::Result<usize> {
    let memory = fs::File::open(format!("/proc/{pid}/mem"))?;
    let mut found = 0;
    for map in read(Path::new(&format!("/proc/{pid}/maps"))).lines() {
        let mut fields = map.split_whitespace();
        let (range, permissions) = (fields.next().unwrap(), fields.next().unwrap());
        if !permissions.starts_with("rw") {
            continue;
        }
        let (start, end) = range.split_once('-').unwrap();
        let [start, end] = [start, end].map(|at| u64::from_str_radix(at, 16).unwrap());
        let mut bytes = vec![0; usize::try_from(end - start).unwrap()];
        memory.read_exact_at(&mut bytes, start)?;
        found += bytes.windows(needle.len()).filter(|w| *w == needle).count();
    }
    Ok(found)
}

/// A PSK is changed because the old one may be known: what is left of it in
/// memory would open the traffic recorded before.
#[test]
fn a_replaced_psk_does_not_stay_in_memory() {
    let psks = [
        *b"\xf1\xe2\xd3\xc4\xb5\xa6\x97\x88yjK<-\x1e\x0f\x0aU\xf3\x8d@\x99\x0c\xe1n5\xb7{\xd2(\x86O\x1a",
        *b"\x0b\xad\xca\xfe\x124Vx\x90\xab\xcd\xefU\xaaw\xee\x81\x1d\xf4c/\xda2\x9eP\xc6\x17k\xe8:\x95\x04",
    ];
    let dns = dns_responder().to_string();
    for method in Method::ALL {
        let psks = psks.each_ref().map(|psk| &psk[..method.key_len()]);
        let texts = psks.map(|psk| base64::engine::general_purpose::STANDARD.encode(psk));
        let dir = scratch(&format!("replaced-psk-{}", method.key_len()));
        let file = dir.join("config.toml");
        let path = file.to_str().unwrap();
        let port = free_port();
        let with = |psk: &str| {
            let text = config(port, "warn", "").replace(PSK, psk);
            text.replace(Method::Aes128Gcm.name(), method.name())
        };
        fs::write(&file, with(&texts[0])).unwrap();
        let (log, _) = log_file(&dir);
        let mut server = Server::start(&file, &log, None);
        server.wait_until("the control socket", || dir.join("control.sock").exists());
        let probe = || {
            let mut args = vec!["probe", "-c", path, "--target", &dns];
            // Without optimization, deciphering a UDP header leaves round keys on
            // the stack.
            if cfg!(debug_assertions) {
                args.push("--tcp");
            }
            let out = ssp(&args);
            assert!(out.status.success(), "{}", stdout(&out));
        };
        let show = || {
            let out = ssp(&["config", "show", "--live", "-c", path]);
            assert!(out.status.success(), "{}", stderr(&out));
        };
        probe();
        show();
        let held = |at: usize| {
            let raw = copies_in_memory(server.id(), psks[at]);
            (raw, copies_in_memory(server.id(), texts[at].as_bytes()))
        };
        // The configuration in force holds both forms.
        let (raw, text) = held(0);
        assert!(raw > 0 && text > 0, "{raw} {text}");
        fs::write(&file, with(&texts[1])).unwrap();
        assert_eq!(stdout(&ssp(&["reload", "-c", path])), "reloaded\n");
        // At once: what runs next may use the stack where copies were left.
        assert_eq!(held(0), (0, 0), "{method}");
        probe();
        show();
        assert_eq!(held(0), (0, 0), "{method}");
        server.terminate();
    }
}

/// Nor does what a reload refused while it held the PSK, somewhere in it.
#[test]
fn a_refused_configuration_leaves_no_psk_in_memory() {
    let mistakes: [fn(String) -> Vec<u8>; 10] = [
        |text| (text + "[tcp]\nidle_timeout =\n").into(),
        |text| (text + "[tcp]\nnone = 1\n").into(),
        |text| (text.replace("=\"", "\"") + "[tcp]\nnone = 1\n").into(),
        |text| (text.replace("=\"", "%3D\"") + "[tcp]\nnone = 1\n").into(),
        |text| {
            let (before, key) = text.split_once("psk = \"").unwrap();
            let (key, after) = key.split_once('"').unwrap();
            let key: Vec<_> = key.bytes().map(|b| format!("\\x{b:02x}")).collect();
            let key = key.concat();
            format!("{before}psk = \"{key}\"{after}").into()
        },
        |text| [text.as_bytes(), b"# \xff\n"].concat(),
        |text| text.replace("psk = ", "psk_file = ").into(),
        |text| {
            let text = text.replace("=\"", "%3D\"");
            text.replace("psk = ", "psk_file = ").into()
        },
        |text| {
            let text = text.replace("==\"", "\"").replace("=\"", "\"");
            text.replace("psk = ", "psk_file = ").into()
        },
        |text| {
            let text = text.replace("method = ", "is = ");
            let text = text.replace("psk = ", "method = ");
            text.replace("is = ", "psk = ").into()
        },
    ];
    for method in Method::ALL {
        let dir = scratch(&format!("refused-psk-{}", method.key_len()));
        let file = dir.join("config.toml");
        let path = file.to_str().unwrap();
        let port = free_port();
        let psks = [11, 22, 33, 44, 55, 66, 77, 88, 99, 111, 122].map(|n| {
            let bytes = (1..=32_u8).map(|at| at.wrapping_mul(101) ^ n);
            let psk: Vec<_> = bytes.take(method.key_len()).collect();
            base64::engine::general_purpose::STANDARD.encode(psk)
        });
        let with = |psk: &str| {
            let text = config(port, "warn", "").replace(PSK, psk);
            text.replace(Method::Aes128Gcm.name(), method.name())
        };
        fs::write(&file, with(&psks[0])).unwrap();
        let (log, _) = log_file(&dir);
        let mut server = Server::start(&file, &log, None);
        server.wait_until("the control socket", || dir.join("control.sock").exists());
        for (at, mistake) in mistakes.iter().enumerate() {
            fs::write(&file, mistake(with(&psks[at]))).unwrap();
            let refused = ssp(&["reload", "-c", path]);
            assert!(!refused.status.success(), "{at}");
            let old = psks[at].trim_end_matches('=').as_bytes();
            // The configuration in force holds one.
            assert_eq!(copies_in_memory(server.id(), old), 1, "{method}: {at}");
            fs::write(&file, with(&psks[at + 1])).unwrap();
            assert_eq!(stdout(&ssp(&["reload", "-c", path])), "reloaded\n");
            assert_eq!(copies_in_memory(server.id(), old), 0, "{method}: {at}");
        }
        server.terminate();
    }
}

/// Its subkeys would open what was recorded of a connection long closed.
#[test]
fn a_closed_connection_leaves_no_subkey_in_memory() {
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    for method in Method::ALL {
        let dir = scratch(&format!("closed-subkeys-{}", method.key_len()));
        let file = dir.join("config.toml");
        let port = free_port();
        let psk = Psk::new(method, &[0x5a; 32][..method.key_len()]).unwrap();
        let text = base64::engine::general_purpose::STANDARD.encode(psk.as_bytes());
        let text = config(port, "warn", "").replace(PSK, &text);
        let text = text.replace(Method::Aes128Gcm.name(), method.name());
        fs::write(&file, text).unwrap();
        let (log, _) = log_file(&dir);
        let mut server = Server::start(&file, &log, None);
        server.wait_until("the control socket", || dir.join("control.sock").exists());
        let [mut stream, mut upstream] = open_connection(port, &psk, 7, &target);
        upstream.write_all(b"x").unwrap();
        let mut salts = [vec![7; method.salt_len()], vec![0; method.salt_len()]];
        stream.read_exact(&mut salts[1]).unwrap();
        let subkeys = salts.map(|salt| {
            let material = [psk.as_bytes(), &salt].concat();
            blake3::derive_key("shadowsocks 2022 session subkey", &material)
        });
        let pid = server.id();
        let held = || subkeys.map(|key| copies_in_memory(pid, &key[..method.key_len()]));
        assert!(held().iter().all(|copies| *copies > 0), "{:?}", held());
        drop((stream, upstream));
        server.wait_until("the subkeys to go", || held() == [0, 0]);
        server.terminate();
    }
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
        status.contains("tcp open=0 accepted=0 rejected: none unreached: none"),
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
    assert_eq!(reasons.len(), 11, "{status}");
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

    // The lines of a reload follow the level it brings.
    let other = config(port, "info", "").replace(PSK, "ZmVkY2JhOTg3NjU0MzIxMA==");
    fs::write(&file, other).unwrap();
    assert_eq!(stdout(&ssp(&["reload", "-c", path])), "reloaded\n");
    assert!(read(&log).contains("psk changed"), "{}", read(&log));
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
