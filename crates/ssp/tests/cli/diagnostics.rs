//! `ssp probe` and `ssp doctor`.

use std::{
    fs,
    path::Path,
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

use crate::{
    PSK, Server, common::free_port, config, dns_responder, dns_responder_after, json, log_file,
    read, scratch, ssp, stderr, stdout,
};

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
    let out = ssp(&["doctor", "-c", cfg, "--no-probe", "--json"]);
    assert!(out.status.success(), "{}", stdout(&out));
    let report = json(&out);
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
    // Whether this host's clock is synchronized is not the test's to say.
    assert!(
        matches!(status("clock").as_deref(), Some("pass" | "warn")),
        "{report}"
    );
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
    assert!(
        !stdout(&out).contains("control socket "),
        "{}",
        stdout(&out)
    );
    // What keeps the server from starting is named.
    fs::write(dir.join("control.sock"), "").unwrap();
    let out = ssp(&["doctor", "-c", cfg, "--no-probe"]);
    assert!(
        stdout(&out).contains("FAIL  control socket   control.socket: something that is not"),
        "{}",
        stdout(&out)
    );
}

/// Linux binds the broadcast address of a network it is on, that of loopback
/// here, and then no client gets through.
#[test]
fn a_broadcast_address_is_not_listened_on() {
    let dir = scratch("broadcast");
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    let text = config(free_port(), "info", "");
    fs::write(&file, &text).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    fs::write(&file, text.replace("[\"127.0.0.1:", "[\"127.255.255.255:")).unwrap();
    let fault = "a broadcast address: nothing can connect to it";
    let diff = ssp(&["config", "diff", "-c", cfg]);
    assert_eq!(diff.status.code(), Some(1));
    let diff = stdout(&diff);
    assert!(diff.contains("a reload would fail: listen: 127.255.255.255:"));
    assert_eq!(diff.matches(fault).count(), 1, "{diff}");
    let reload = ssp(&["reload", "-c", cfg]);
    assert_eq!(reload.status.code(), Some(1));
    assert!(stderr(&reload).contains(fault), "{}", stderr(&reload));
    server.terminate();

    let check = stdout(&ssp(&["check", "-c", cfg]));
    assert!(check.contains(fault), "{check}");
    let report = json(&ssp(&["doctor", "-c", cfg, "--no-probe", "--json"]));
    assert_eq!(check_status(&report, "listen").as_deref(), Some("fail"));
    let run = ssp(&["run", "-c", cfg]);
    assert_eq!(run.status.code(), Some(1));
}

#[test]
fn probe_names_the_setting_that_forbids_its_target() {
    let dir = scratch("probe-private");
    let file = dir.join("config.toml");
    let text = config(free_port(), "info", "");
    fs::write(
        &file,
        text.replace("block_private = false", "block_private = true"),
    )
    .unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    let dns = dns_responder().to_string();
    let probed = json(&ssp(&[
        "probe",
        "-c",
        file.to_str().unwrap(),
        "--target",
        &dns,
        "--timeout",
        "1",
        "--json",
    ]));
    for transport in ["tcp", "udp"] {
        let error = probed[transport]["error"].as_str().unwrap();
        assert!(
            error.ends_with(&format!(
                "; outbound.block_private is on, which keeps clients from {dns}"
            )),
            "{error}"
        );
    }
    server.terminate();
}

#[test]
fn doctor_fails_a_lookup_without_an_address() {
    let dir = scratch("doctor-dns");
    let file = dir.join("config.toml");
    // Answers every query with "no such name".
    let dns = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let at = dns.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = dns.recv_from(&mut buf) {
            // The question ends after the name's zero byte, type and class.
            let end = 12 + buf[12..n].iter().position(|&b| b == 0).unwrap() + 1 + 4;
            buf[2..12].copy_from_slice(&[0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0]);
            let _ = dns.send_to(&buf[..end], from);
        }
    });
    fs::write(
        &file,
        config(free_port(), "info", "").replace("127.0.0.1:9", &at),
    )
    .unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    let out = ssp(&[
        "doctor",
        "-c",
        file.to_str().unwrap(),
        "--no-probe",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report = json(&out);
    assert_eq!(
        check_status(&report, "dns").as_deref(),
        Some("fail"),
        "{report}"
    );
    server.terminate();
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
    // So does one in a missing directory, unless systemd is to provide it.
    let inside = read(&file).replace("psk_file = \"psk\"", "psk_file = \"none/psk\"");
    fs::write(&file, inside).unwrap();
    assert_eq!(psk(0o600), "fail");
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

/// `ssp` with `args`, stopped and continued as by Ctrl-Z and `fg` at these
/// milliseconds since its start.
fn stopped(args: &[&str], at: &[(u64, u64)]) -> Output {
    let started = Instant::now();
    let child = Command::new(env!("CARGO_BIN_EXE_ssp"))
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id().to_string();
    for &(stop, resume) in at {
        for (signal, at) in [("-STOP", stop), ("-CONT", resume)] {
            std::thread::sleep(Duration::from_millis(at).saturating_sub(started.elapsed()));
            let sent = Command::new("kill").args([signal, &pid]).status().unwrap();
            assert!(sent.success());
        }
    }
    child.wait_with_output().unwrap()
}

/// A probe that was stopped waits on: the kernel interrupts a read that has a
/// timeout.
#[test]
fn a_probe_that_was_stopped_waits_on() {
    let dir = scratch("probe-stopped");
    let file = dir.join("config.toml");
    // Connections wait unaccepted, datagrams unread.
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp.local_addr().unwrap();
    let _udp = std::net::UdpSocket::bind(addr).unwrap();
    fs::write(&file, config(addr.port(), "info", "")).unwrap();
    // TCP is probed first, then UDP.
    let out = stopped(
        &["probe", "--timeout", "2", "-c", file.to_str().unwrap()],
        &[(500, 700), (2500, 2700)],
    );
    let text = format!("{}{}", stdout(&out), stderr(&out));
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert_eq!(text.matches("no reply within 2s").count(), 2, "{text}");
}

/// The time may be up by then.
#[test]
fn a_probe_reads_the_reply_that_came_while_it_was_stopped() {
    let dir = scratch("probe-late");
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    let dns = dns_responder_after(Duration::from_millis(600)).to_string();
    let text = config(free_port(), "info", "").replace("127.0.0.1:9", &dns);
    fs::write(&file, text).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    let out = stopped(
        &[
            "probe",
            "--udp",
            "--timeout",
            "1",
            "--target",
            &dns,
            "-c",
            cfg,
        ],
        &[(300, 1500)],
    );
    assert!(stdout(&out).contains("udp ok"), "{}", stdout(&out));
}

/// Its directory gone, the server cannot read its file again, whatever is now
/// in the place of both.
#[test]
fn doctor_tells_a_file_put_in_the_place_of_the_servers() {
    let dir = scratch("doctor-replaced");
    let (home, socket) = (dir.join("home"), dir.join("control.sock"));
    fs::create_dir(&home).unwrap();
    let file = home.join("config.toml");
    let text = config(free_port(), "info", "").replace("control.sock", socket.to_str().unwrap());
    fs::write(&file, &text).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start_in(&home, &log);
    server.wait_until("the control socket", || socket.exists());
    let doctor = || {
        let out = Command::new(env!("CARGO_BIN_EXE_ssp"))
            .args(["doctor", "-c", "config.toml", "--no-probe", "--json"])
            .current_dir(&home)
            .output()
            .unwrap();
        check_status(&json(&out), "config in force")
    };
    assert_eq!(doctor().as_deref(), Some("pass"));
    fs::remove_dir_all(&home).unwrap();
    fs::create_dir(&home).unwrap();
    fs::write(&file, &text).unwrap();
    assert_eq!(doctor().as_deref(), Some("warn"));
}

#[test]
fn probe_explains_a_reply_that_stops_partway() {
    use std::io::{Read as _, Write as _};
    let dir = scratch("probe-partway");
    let file = dir.join("config.toml");
    fs::write(&file, config(free_port(), "info", "")).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    // Sends one byte of an answer, then closes the first connection and
    // leaves the second open.
    let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = target.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for (n, mut stream) in target.incoming().flatten().enumerate() {
            let _ = stream.read(&mut [0u8; 512]);
            let _ = stream.write_all(&[0]);
            if n > 0 {
                held.push(stream);
            }
        }
    });
    for why in [
        format!("{at} closed the connection"),
        format!("{at} did not finish answering within 1s"),
    ] {
        let probed = json(&ssp(&[
            "probe",
            "-c",
            file.to_str().unwrap(),
            "--tcp",
            "--target",
            &at,
            "--timeout",
            "1",
            "--json",
        ]));
        assert_eq!(
            probed["tcp"]["error"],
            format!("the reply stopped partway: {why}")
        );
    }
    server.terminate();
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
    let refusing = format!("127.0.0.1:{}", free_port());
    let args = ["probe", "-c", cfg, "--udp", "--server", &refusing, "--json"];
    assert_eq!(
        json(&ssp(&args))["udp"]["error"],
        format!("nothing receives UDP at {refusing} (udp.enabled = false?)")
    );
}
