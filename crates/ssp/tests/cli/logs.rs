//! What the server logs, and `ssp log` reading it back.

use std::{
    fs,
    io::Write as _,
    net::{SocketAddr, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use ss2022::{
    Address, Method, Psk, Salt,
    client::{RequestSealer, seal_client_packet},
    tcp::request_fixed_len,
    udp::{HeaderKey, SeparateHeader, SessionKey},
};

use crate::{
    PSK, Server,
    common::{Scratch, free_port, now},
    config, dns_responder, fails, json, log_file, misused, read, scratch, ssp, stderr, stdout,
};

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
    for (key, want) in [("target", dns.as_str()), ("remote", dns.as_str())] {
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

#[test]
fn access_records_say_why_a_relay_failed() {
    let dir = scratch("access-failed");
    let file = dir.join("config.toml");
    let port = free_port();
    let text = config(port, "info", "").replace(
        "[log]\nlevel = \"info\"\n",
        "[log]\nlevel = \"info\"\nformat = \"json\"\naccess = true\n",
    );
    fs::write(&file, text).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || dir.join("control.sock").exists());

    let psk = Psk::from_base64(Method::Aes128Gcm, PSK).unwrap();
    let listening = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let open = listening.local_addr().unwrap();
    let closed = SocketAddr::from(([127, 0, 0, 1], free_port()));
    for (salt, target) in [(1, closed), (2, open)] {
        let mut wire = Vec::new();
        RequestSealer::new(&psk, Salt::new(&[salt; 16]))
            .seal_head(&Address::Ip(target), 0, b"x", now(), &mut wire)
            .unwrap();
        // Ends inside the length chunk after the header.
        wire.push(0);
        TcpStream::connect(("127.0.0.1", port))
            .unwrap()
            .write_all(&wire)
            .unwrap();
    }
    server.wait_until("both records", || records(&log, "tcp closed").len() == 2);
    let all = records(&log, "tcp closed");
    let of = |target: SocketAddr| {
        let target = target.to_string();
        all.iter().find(|r| r["target"] == target).unwrap()
    };
    let refused = of(closed);
    assert_eq!(refused["end"], "dial", "{refused}");
    let error = refused["error"].as_str().unwrap();
    assert!(error.contains("refused"), "{refused}");
    assert!(refused.get("remote").is_none(), "{refused}");
    assert_eq!(refused["up"], 0, "{refused}");
    let cut = of(open);
    assert_eq!(cut["end"], "error", "{cut}");
    assert_eq!(cut["error"], "unexpected end of file", "{cut}");
    assert_eq!(cut["up"], 1, "{cut}");
}

#[test]
fn a_log_without_records_says_how_to_get_them() {
    let dir = scratch("log-none");
    let (log, _) = log_file(&dir);
    fs::write(&log, "2026-01-01T00:00:00Z INFO stopped\n").unwrap();
    let log = log.to_str().unwrap();
    for command in ["conns", "top"] {
        assert_eq!(
            stdout(&ssp(&["log", command, "--file", log])),
            "no tcp closed records in range: \
             the server writes them with [log] access = true\n"
        );
    }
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

/// Each rejection gets a line with its client, what arrived and, for a
/// timestamp out of range, by how much; `ssp log rejects` groups them.
#[test]
fn rejections_are_logged_with_their_client() {
    let dir = scratch("rejects");
    let file = dir.join("config.toml");
    let port = free_port();
    let text = config(port, "info", "").replace(
        "[log]\nlevel = \"info\"\n",
        "[log]\nlevel = \"info\"\nformat = \"json\"\n",
    );
    fs::write(&file, text).unwrap();
    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || dir.join("control.sock").exists());

    let method = Method::Aes128Gcm;
    let psk = Psk::from_base64(method, PSK).unwrap();
    let target = Address::Ip("192.0.2.1:80".parse().unwrap());
    let stale = now() - 120;
    let request = |salt, time| {
        let mut head = Vec::new();
        RequestSealer::new(&psk, Salt::new(&[salt; 16]))
            .seal_head(&target, 0, b"x", time, &mut head)
            .unwrap();
        head
    };
    let head = request(7, stale);
    let mut tampered = request(8, now());
    *tampered.last_mut().unwrap() ^= 1;
    let packet = seal_client_packet(
        &HeaderKey::new(&psk),
        &SessionKey::new(&psk, 9),
        SeparateHeader {
            session_id: 9,
            packet_id: 0,
        },
        &target,
        0,
        b"x",
        stale,
    );
    let server_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    for bytes in [&head[..], &[0x5a][..], &tampered[..]] {
        TcpStream::connect(server_addr)
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .send_to(&packet, server_addr)
        .unwrap();
    server.wait_until("the rejection lines", || {
        records(&log, "tcp rejected").len() == 3 && records(&log, "udp rejected").len() == 1
    });

    let tcp = records(&log, "tcp rejected");
    let by_reason = |reason: &str| tcp.iter().find(|r| r["reason"] == reason).unwrap();
    let late = by_reason("timestamp");
    assert!(late["id"].is_u64(), "{late}");
    assert_eq!(late["bytes"], request_fixed_len(method), "{late}");
    let skew = late["skew_s"].as_i64().unwrap();
    assert!((-125..=-119).contains(&skew), "{late}");
    let garbage = by_reason("malformed");
    assert_eq!(garbage["bytes"], 1, "{garbage}");
    assert!(garbage.get("skew_s").is_none(), "{garbage}");
    // Both reads count: the fixed header passed, the variable one did not.
    let variable = by_reason("auth");
    assert_eq!(variable["bytes"], tampered.len(), "{variable}");
    let udp = &records(&log, "udp rejected")[0];
    assert_eq!(udp["reason"], "timestamp", "{udp}");
    assert_eq!(udp["bytes"], packet.len(), "{udp}");
    assert!(udp["skew_s"].as_i64().is_some_and(|s| s <= -119), "{udp}");
    for line in tcp.iter().chain([udp]) {
        assert_eq!(line["level"], "info", "{line}");
        assert!(
            line["peer"].as_str().unwrap().starts_with("127.0.0.1:"),
            "{line}"
        );
        assert!(line.get("unlogged").is_none(), "{line}");
    }
    server.terminate();

    let report = json(&ssp(&[
        "log",
        "rejects",
        "--file",
        log.to_str().unwrap(),
        "--json",
    ]));
    assert_eq!(report["lines"], 4, "{report}");
    assert_eq!(report["unlogged"], 0, "{report}");
    let rows = report["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 4, "{report}");
    assert!(
        rows.iter()
            .all(|r| r["client"] == "127.0.0.1" && r["count"] == 1)
    );
    let row = rows
        .iter()
        .find(|r| r["net"] == "tcp" && r["reason"] == "timestamp")
        .unwrap();
    assert_eq!(row["skew_min"], skew, "{row}");
    assert_eq!(row["skew_max"], skew, "{row}");
}

/// Rejection lines from two clients, in both formats.
const REJECTED: &str = r#"2026-12-09T18:32:30Z INFO tcp rejected id=7 peer=[2408:823c:e17:5ae0::1]:5000 reason=timestamp bytes=48 skew_s=-1834
2026-12-09T20:42:30Z INFO tcp rejected id=9 peer=[2408:823c:e17:5ae0::2]:5001 reason=timestamp bytes=48 skew_s=-60
{"time":"2026-12-10T09:19:57Z","level":"info","msg":"tcp rejected","id":12,"peer":"198.51.100.4:3000","reason":"auth","bytes":221,"unlogged":5}
2026-12-10T09:20:00Z INFO udp rejected peer=198.51.100.4:3001 reason=auth bytes=80
2026-12-10T09:21:00Z INFO tcp rejected id=13 peer=198.51.100.4:3002 reason=auth bytes=7
2026-12-10T09:22:00Z INFO tcp closed id=14 peer=198.51.100.4:3003 target=a.test:443 up=0 down=0 duration_ms=1 end=eof
"#;

#[test]
fn log_rejects_groups_by_client_and_reason() {
    let dir = scratch("log-rejects");
    let file = dir.join("ssp.log");
    fs::write(&file, REJECTED).unwrap();
    let f = file.to_str().unwrap();
    let report = json(&ssp(&["log", "rejects", "--file", f, "--json"]));
    assert_eq!(report["lines"], 5, "{report}");
    assert_eq!(report["unlogged"], 5, "{report}");
    let rows: Vec<_> = report["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["client"].as_str().unwrap(),
                r["net"].as_str().unwrap(),
                r["reason"].as_str().unwrap(),
                r["count"].as_u64().unwrap(),
                r["skew_min"].as_i64(),
                r["skew_max"].as_i64(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("198.51.100.4", "tcp", "auth", 2, None, None),
            (
                "2408:823c:e17:5ae0::/64",
                "tcp",
                "timestamp",
                2,
                Some(-1834),
                Some(-60)
            ),
            ("198.51.100.4", "udp", "auth", 1, None, None),
        ]
    );
    assert_eq!(report["rows"][0]["first"], 1_796_894_397, "{report}");
    assert_eq!(report["rows"][0]["last"], 1_796_894_460, "{report}");

    let text = stdout(&ssp(&["log", "rejects", "-n", "2", "--file", f]));
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");
    assert!(lines[2].starts_with("2408:823c:e17:5ae0::/64"), "{text}");
    assert!(lines[2].ends_with(" -1834..-60"), "{text}");
    assert!(lines[1].ends_with(" -"), "{text}");
    assert_eq!(
        lines[3],
        "5 lines, 5 more rejections not logged (ssp log stats counts them all)"
    );

    let none = dir.join("none.log");
    fs::write(&none, "2026-12-10T09:22:00Z INFO stopped\n").unwrap();
    assert_eq!(
        stdout(&ssp(&["log", "rejects", "--file", none.to_str().unwrap()])),
        "no rejection lines in range\n"
    );
}

/// A header that comes again was made at the same time, however late it is.
#[test]
fn log_rejects_counts_distinct_headers() {
    let dir = scratch("log-rejects-headers");
    let file = dir.join("ssp.log");
    fs::write(
        &file,
        "2026-12-20T15:32:17Z INFO tcp rejected id=1 peer=[2001:db8:1::1]:59108 reason=timestamp bytes=43 skew_s=-70
2026-12-20T15:32:32Z INFO tcp rejected id=2 peer=[2001:db8:1::1]:38856 reason=timestamp bytes=43 skew_s=-85
2026-12-20T15:33:32Z INFO tcp rejected id=3 peer=[2001:db8:1::1]:38857 reason=timestamp bytes=43 skew_s=-85
2026-12-20T15:33:40Z INFO tcp rejected id=4 peer=[2001:db8:2::1]:38858 reason=timestamp bytes=43 skew_s=-60
INFO tcp rejected id=6 peer=[2001:db8:2::1]:38860 reason=timestamp bytes=43 skew_s=-85
2026-12-20T15:34:00Z INFO tcp rejected id=5 peer=[2001:db8:1::1]:38859 reason=auth bytes=43
2026-12-20T15:34:00Z INFO udp rejected peer=[2001:db8:1::1]:4000 reason=timestamp bytes=80 skew_s=-70
",
    )
    .unwrap();
    let f = file.to_str().unwrap();
    let report = json(&ssp(&["log", "rejects", "--file", f, "--json"]));
    let rows: Vec<_> = report["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["client"].as_str().unwrap(),
                r["net"].as_str().unwrap(),
                r["reason"].as_str().unwrap(),
                r["count"].as_u64().unwrap(),
                r["headers"].as_u64(),
            )
        })
        .collect();
    // An untimed line cannot say when its header was made, so its row does
    // not claim that one came twice.
    assert_eq!(
        rows,
        [
            ("2001:db8:1::/64", "tcp", "timestamp", 3, Some(2)),
            ("2001:db8:2::/64", "tcp", "timestamp", 2, None),
            ("2001:db8:1::/64", "tcp", "auth", 1, None),
            ("2001:db8:1::/64", "udp", "timestamp", 1, None),
        ]
    );
    let text = stdout(&ssp(&["log", "rejects", "--file", f]));
    let columns: Vec<Vec<&str>> = text
        .lines()
        .map(|l| l.split_whitespace().take(5).collect())
        .collect();
    assert_eq!(columns[0][3..], ["count", "headers"], "{text}");
    assert_eq!(columns[1][3..], ["3", "2"], "{text}");
    assert_eq!(columns[2][3..], ["2", "-"], "{text}");
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[4].ends_with(" 15:34:00 -70"), "{text}");
    assert_eq!(lines[5], "7 lines", "{text}");
}

/// A log in both formats, as a server that changed `[log] format` leaves it.
const ANALYSED: &str = r#"WARN dns server failed server=ads error="untimed"
WARN b untimed
WARN a untimed
2026-12-08T01:00:00Z INFO serving listen=[::1]:18885
2026-12-08T01:10:00Z INFO stats interval_s=600 tcp_open=3 tcp_new=10 udp_open=1 udp_new=2 up=1000 down=50000 tcp_connect="<0.1s=8 <1s=1" tcp_rejected="auth=2" udp_rejected=none tcp_unreached="dns=2 timeout=1" udp_unreached=none rss=10485760
{"time":"2026-12-08T01:20:00Z","level":"info","msg":"stats","interval_s":600,"tcp_open":5,"tcp_new":4,"udp_open":0,"udp_new":0,"up":24,"down":1024,"tcp_connect":"<0.1s=3 >2s=1","tcp_rejected":"auth=1 limit=1","udp_rejected":"none","tcp_unreached":"dns=1","udp_unreached":"private=1","rss":20971520}
2026-12-08T01:30:00Z INFO tcp closed id=1 peer=192.0.2.7:5000 target=example.com:443 remote=203.0.113.1:443 connect_ms=12 up=100 down=2000 duration_ms=1500 end=eof
2026-12-08T01:31:00Z INFO tcp closed id=2 peer=192.0.2.7:5001 target=bad.test:443 up=0 down=0 duration_ms=5 end=dial error="no address"
2026-12-08T01:31:30Z WARN dns server failed server=ads error="timed out"
{"time":"2026-12-08T01:32:00Z","level":"info","msg":"tcp closed","id":3,"peer":"[2001:db8::2]:6000","target":"203.0.113.9:80","up":0,"down":0,"duration_ms":0,"end":"aborted"}
not a record
2026-12-08T01:42:00Z WARN dns server failed server=ads error="dns failed"
2026-12-08T01:05:00Z WARN dns server failed server=ads error="early"
2026-12-08T01:33:00Z INFO udp routed id=4 peer=192.0.2.7:5002 target=dns.test:53 remote=203.0.113.53:53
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
        rows[0]["tcp_connect"],
        serde_json::json!({"<0.1s": 11, "<1s": 1, ">2s": 1})
    );
    // Lines from before the field was there.
    assert_eq!(rows[1]["tcp_connect"], serde_json::json!({}));
    assert_eq!(
        rows[0]["tcp_rejected"],
        serde_json::json!({"auth": 3, "limit": 1})
    );
    assert_eq!(rows[0]["udp_rejected"], serde_json::json!({}));
    assert_eq!(
        rows[0]["tcp_unreached"],
        serde_json::json!({"dns": 3, "timeout": 1})
    );
    assert_eq!(
        stats["total"]["udp_unreached"],
        serde_json::json!({"private": 1})
    );
    for (key, want) in [
        ("starts", 1),
        ("tcp_new", 15),
        ("udp_new", 2),
        ("up", 1025),
        ("down", 51_026),
    ] {
        assert_eq!(stats["total"][key], want, "{key}: {stats}");
    }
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
    assert!(
        text.contains(
            " MiB  <0.1s=11 <1s=1 >2s=1  tcp auth=3 limit=1  tcp dns=3 timeout=1, udp private=1\n"
        ),
        "{text}"
    );

    let without = text.lines().nth(2).unwrap();
    assert!(without.contains(" MiB  -  "), "{text}");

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
    assert_eq!(keys(&top), ["example.com", "203.0.113.9", "bad.test"]);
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
fn log_stats_puts_a_line_in_the_row_it_mostly_covers() {
    let dir = scratch("log-stats-rows");
    let file = dir.join("ssp.log");
    let line = |time, tcp_new| {
        format!("2026-12-08T{time}Z INFO stats interval_s=600 tcp_open=0 tcp_new={tcp_new}\n")
    };
    let text = line("02:04:59", 1) + &line("02:05:00", 2) + &line("02:14:59", 4);
    fs::write(&file, text).unwrap();
    let rows = |range: &[&str]| -> Vec<(u64, u64)> {
        let stats = analyse(&file, &[&["stats", "--every", "1h"], range].concat());
        let rows = stats["rows"].as_array().unwrap().iter();
        let number = |v: &serde_json::Value| v.as_u64().unwrap();
        rows.map(|r| (number(&r["start"]), number(&r["tcp_new"])))
            .collect()
    };
    let (one, two) = ((1_796_691_600, 1), (1_796_695_200, 6));
    assert_eq!(rows(&[]), [one, two]);
    assert_eq!(rows(&["--since", "2026-12-08T02:00"]), [two]);
    assert_eq!(rows(&["--until", "2026-12-08T02:00"]), [one]);

    let endless = format!("2026-12-08T02:00:00Z INFO stats interval_s={}\n", u64::MAX);
    fs::write(&file, endless).unwrap();
    assert_eq!(rows(&[]), [(0, 0)]);
}

#[test]
fn results_and_errors_escape_what_a_terminal_would_not_show() {
    let dir = scratch("log-json-hidden");
    let file = dir.join("a\u{202e}b.log");
    let path = file.to_str().unwrap();
    fails(&["log", "conns", "--file", path], r"a\u{202e}b.log: ");
    let conns = ["log", "conns", "--json", "--file", path];
    let missing = ssp(&conns);
    let escaped = ["a", "u202eb.log"].join("\\");
    assert!(stdout(&missing).contains(&escaped), "{missing:?}");
    let line = "INFO tcp closed id=1 target=\"c\u{202e}\u{9b}d:443\"\n";
    fs::write(&file, line).unwrap();
    let shown = ssp(&conns);
    let escaped = ["c", "u202e", "u009bd:443"].join("\\");
    assert!(stdout(&shown).contains(&escaped), "{shown:?}");
    let target = &json(&shown)["records"][0]["target"];
    assert_eq!(target, "c\u{202e}\u{9b}d:443");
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
        (&["--host", "example:443"], &[1]),
        (&["--end", "aborted,eof"], &[1, 3]),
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
        "2026-12-08 01:31:00 #2 192.0.2.7:5001 bad.test:443 dial 0 B/0 B 0.0s: no address\n"
    );

    // Untimed lines count without a range; ties go by level, then message;
    // a line out of order moves neither the last time nor the example.
    let errors = analyse(&file, &["errors"]);
    assert_eq!(
        errors["problems"],
        serde_json::json!([
            {"level": "warn", "msg": "dns server failed", "count": 4,
             "first": 1_796_691_900, "last": 1_796_694_120, "example": "server=ads error=\"dns failed\""},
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
        lines[1].ends_with(r#"dns server failed  [server=ads error="dns failed"]"#),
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
    for command in ["conns", "top", "rejects"] {
        misused(&["log", command, "-n", "0"], "non-zero");
    }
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
    let udp = analyse(&file, &["top", "--udp"]);
    assert_eq!(udp["rows"][0].get("up"), None, "{udp}");
}

#[test]
fn log_analysis_reads_the_journal_through_journalctl() {
    let dir = scratch("log-journal");
    // What `journalctl --output json` prints: ssp's lines without time,
    // one that is not ssp's, and a message journald kept as bytes.
    let records = [
        r#"{"MESSAGE":"INFO tcp closed id=9 peer=192.0.2.1:1 target=a.test:443 up=1 down=2 duration_ms=3 end=eof","PRIORITY":"6","__REALTIME_TIMESTAMP":"1796691600000000"}"#,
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
    let without = Command::new(env!("CARGO_BIN_EXE_ssp"))
        .args(["log", "errors"])
        .env("PATH", dir.join("empty"))
        .output()
        .unwrap();
    assert!(stderr(&without).contains("--file"), "{without:?}");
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
    // Late enough for the `stats` line whose time is before it.
    run(&["log", "stats", "--until", "2026-12-08T01:00", "--json"]);
    assert_eq!(
        read(&dir.join("args")),
        "--unit ssp --output json --all --no-pager --until=@1796692200\n"
    );
    let errors = run(&["log", "errors", "--json"]);
    assert_eq!(errors["problems"][0]["msg"], "bad \u{fffd}", "{errors}");
    assert_eq!(errors["problems"].as_array().unwrap().len(), 1, "{errors}");
    // The same records saved from another host.
    let saved = analyse(&dir.join("records"), &["conns"]);
    assert_eq!(saved["records"], conns["records"]);
}

#[test]
fn under_journald_lines_carry_their_priority() {
    let dir = scratch("journal");
    let file = dir.join("config.toml");
    fs::write(&file, config(free_port(), "info", "")).unwrap();
    let (log, stream) = log_file(&dir);
    let mut server = Server::start(&file, &log, Some(&stream));
    server.wait_until("the serving line", || read(&log).contains("serving"));
    let socket = dir.join("control.sock");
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
    assert!(text.contains(" udp=true "), "{text}");
    assert!(text.contains("<3>ERROR reload failed"), "{text}");
    assert!(
        text.contains(
            "<3>ERROR reload failed, keeping the running configuration error=\"parse: line 1, "
        ),
        "{text}"
    );
    // No timestamps: journald adds its own.
    assert!(text.lines().all(|line| line.starts_with('<')), "{text}");

    // Errors printed on the way out: every line of a multi-line one.
    let missing = dir.join("no\nsuch.toml");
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
            .args(["check", "-c", missing.to_str().unwrap()])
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

    // A warning beside a link, which stays free of prefixes.
    fs::write(&file, config(8388, "info", "")).unwrap();
    fs::write(&log, "").unwrap();
    let link = Command::new(env!("CARGO_BIN_EXE_ssp"))
        .args(["share", "-c", file.to_str().unwrap()])
        .args(["--host", "2001:db8::1", "--reveal"])
        .env("JOURNAL_STREAM", &stream)
        .stderr(fs::File::options().append(true).open(&log).unwrap())
        .output()
        .unwrap();
    assert!(stdout(&link).starts_with("ss://"), "{}", stdout(&link));
    let text = read(&log);
    assert!(text.starts_with("<4>warning: no listen address"), "{text}");
}
