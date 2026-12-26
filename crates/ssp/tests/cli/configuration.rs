//! `ssp check` and `ssp config`, on files and on a running server.

use std::{
    fs,
    io::Write as _,
    os::unix::fs::MetadataExt as _,
    process::{Command, Stdio},
};

use crate::{
    AES_128, AES_256, PSK, Server, common::free_port, config, exits, fails, json, log_file,
    misused, read, scratch, ssp, stderr, stdout,
};

#[test]
fn check_accepts_valid_files_and_rejects_invalid_ones() {
    let dir = scratch("check");
    let file = dir.join("config.toml");
    let path = file.to_str().unwrap();
    fs::write(&file, config(8388, "info", "")).unwrap();
    assert_eq!(stdout(&ssp(&["check", "-c", path])), "ok\n");
    assert_eq!(
        json(&ssp(&["check", "-c", path, "--json"])),
        serde_json::json!({"warnings": []})
    );
    // What is where the control socket goes: a socket, a file, and a file
    // for its directory.
    let socket = dir.join("control.sock");
    let text = |name: &str| config(8388, "info", "").replace("control.sock", name);
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    assert_eq!(stdout(&ssp(&["check", "-c", path])), "ok\n");
    drop(listener);
    fs::write(&file, text("config.toml")).unwrap();
    assert_eq!(
        stdout(&ssp(&["check", "-c", path])),
        "warning: control.socket: something that is not a socket is there\nok\n"
    );
    fs::write(&file, text("config.toml/sock")).unwrap();
    assert_eq!(
        json(&ssp(&["check", "-c", path, "--json"]))["warnings"],
        serde_json::json!(["control.socket: Not a directory (os error 20)"])
    );
    assert_eq!(
        stdout(&ssp(&["config", "set", "log.level", "warn", "-c", path])),
        "warning: control.socket: Not a directory (os error 20)\nlog.level = \"warn\"\n"
    );
    // A directory that never resolves, and one that is not there yet.
    std::os::unix::fs::symlink("loop", dir.join("loop")).unwrap();
    for (socket, warnings) in [
        (
            "loop/sock",
            serde_json::json!(["control.socket: Too many levels of symbolic links (os error 40)"]),
        ),
        ("missing/sock", serde_json::json!([])),
    ] {
        fs::write(&file, text(socket)).unwrap();
        assert_eq!(
            json(&ssp(&["check", "-c", path, "--json"]))["warnings"],
            warnings
        );
    }
    // Short enough as written, not with the directory it is in.
    let name = "s".repeat(107);
    let len = dir.join(&name).as_os_str().len();
    fs::write(&file, text(&name)).unwrap();
    assert_eq!(
        json(&ssp(&["check", "-c", path, "--json"]))["warnings"],
        serde_json::json!([format!(
            "control.socket: {len} bytes with its directory, over the 107 a socket path may have"
        )])
    );
    // However the file is named.
    let out = Command::new(env!("CARGO_BIN_EXE_ssp"))
        .args(["check", "-c", "config.toml"])
        .current_dir(&*dir)
        .output()
        .unwrap();
    assert!(stdout(&out).contains("a socket path may have, if the configuration is named by its"));
    // Counted as it is bound, `.` included.
    let name = "s".repeat(106 - dir.as_os_str().len());
    for (name, warned) in [(name.clone(), false), (format!("./{name}"), true)] {
        fs::write(&file, text(&name)).unwrap();
        let out = stdout(&ssp(&["check", "-c", path]));
        assert_eq!(out.contains("109 bytes"), warned, "{out}");
        assert_eq!(out == "ok\n", !warned, "{out}");
    }
    // journald reads a line's priority from its prefix.
    let (journal, stream) = log_file(&dir);
    let status = Command::new(env!("CARGO_BIN_EXE_ssp"))
        .args(["check", "-c", path])
        .env("JOURNAL_STREAM", stream)
        .stdout(fs::File::create(&journal).unwrap())
        .status()
        .unwrap();
    assert!(status.success());
    let logged = read(&journal);
    assert!(
        logged.starts_with("<4>warning: control.socket: 109 bytes"),
        "{logged}"
    );
    fs::write(&file, text("control.sock")).unwrap();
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

/// As generated, cut short, or as an `ss://` link has it.
#[test]
fn a_psk_in_the_wrong_place_is_not_repeated() {
    let dir = scratch("misplaced");
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    let bare = PSK.trim_end_matches('=');
    // Base64 of the method and the key.
    let user = "MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206TURFeU16UTFOamM0T1dGaVkyUmxaZz09";
    let link = format!("ss://{AES_128}:{bare}%3D%3D@192.0.2.1:8388");
    let valid = config(free_port(), "info", "");
    for key in [
        PSK,
        bare,
        &bare[..20],
        &link,
        &format!("ss://{user}@192.0.2.1:8388"),
    ] {
        let shown = |args: &[&str]| {
            let out = ssp(args);
            let shown = stdout(&out) + &stderr(&out);
            for part in [&bare[..12], &bare[8..20], &user[..12], &user[40..52]] {
                assert!(!shown.contains(part), "{args:?}: {shown}");
            }
            shown
        };
        let hidden = |args: &[&str]| {
            let shown = shown(args);
            assert!(shown.contains("<hidden sha256:"), "{args:?}: {shown}");
        };
        let refused = |args: &[&str], why: &str| {
            let shown = shown(args);
            assert!(shown.contains(why), "{args:?}: {shown}");
        };

        fs::write(&file, valid.replace("control.sock", key)).unwrap();
        let why = "control.socket takes a path, and this may be a PSK";
        // Before the one that would go on running.
        refused(&["check", "-c", cfg], why);
        refused(&["run", "-c", cfg], why);
        refused(&["status", "-c", cfg], why);
        refused(&["reload", "-c", cfg, "--json"], why);
        refused(&["doctor", "--no-probe", "-c", cfg], why);
        hidden(&["config", "show", "-c", cfg]);

        let psk_file = format!("psk_file = \"{key}\"");
        fs::write(&file, valid.replace(&format!("psk = \"{PSK}\""), &psk_file)).unwrap();
        let why = "psk_file: no such file; not repeated here, as it may be a PSK";
        refused(&["check", "-c", cfg], why);
        refused(&["doctor", "--no-probe", "-c", cfg], why);
        hidden(&["config", "get", "psk_file", "-c", cfg]);

        fs::write(&file, valid.replace(AES_128, key)).unwrap();
        refused(&["check", "-c", cfg], "method: use 2022-");
        hidden(&["config", "show", "-c", cfg]);

        for (from, to) in [
            ("\"info\"", format!("\"{key}\"")),
            ("[\"127.0.0.1:9\"]", format!("\"{key}\"")),
            ("block_private", format!("\"{key}\"")),
            ("[log]", format!("[tcp]\nidle_timeout = \"{key}\"\n[log]")),
        ] {
            fs::write(&file, valid.replace(from, &to)).unwrap();
            hidden(&["check", "-c", cfg]);
            hidden(&["config", "show", "-c", cfg, "--json"]);
        }

        fs::write(&file, &valid).unwrap();
        for args in [
            &["config", "get", key][..],
            &["config", "set", key, "1"],
            &["config", "set", "log.level", key],
        ] {
            hidden(&[args, &["-c", cfg]].concat());
            hidden(&[args, &["-c", cfg, "--json"]].concat());
        }
        shown(&["config", "unset", key, "-c", cfg]);
        for path in [format!("tcp.{key}"), format!("{key}.x")] {
            hidden(&["config", "get", &path, "-c", cfg]);
            hidden(&["config", "set", &path, "1", "-c", cfg]);
        }
        hidden(&[key]);
        hidden(&["check", key]);
        hidden(&["log", "level", key]);
        hidden(&["check", "--json", key]);
        // In place of a path or a host.
        for args in [
            &["check", "-c", key][..],
            &["check", &format!("--config={key}")],
            &["check", &format!("-c{key}")],
            &["status", "--socket", key],
            &["doctor", "--no-probe", "-c", key],
            &["log", "errors", "--file", key],
        ] {
            hidden(args);
        }
        // Without a scheme or padding it would do as the host of the link.
        if key.contains([':', '=']) {
            hidden(&["share", "-c", cfg, "--host", key]);
        }
    }
    let name = ["probe", "-c", cfg, "--name", bare];
    assert!(!stdout(&ssp(&name)).contains(bare));
}

/// What may be a PSK by its looks is a path where there is such a file.
#[test]
fn a_file_there_is_may_have_any_name() {
    let dir = scratch("mixed-case");
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    let name = "keys/ServerKeyOne.txt";
    let psk_file = format!("psk_file = \"{name}\"");
    let text = config(free_port(), "info", "").replace(&format!("psk = \"{PSK}\""), &psk_file);
    fs::write(&file, text).unwrap();
    fails(&["check", "-c", cfg], "psk_file: no such file");
    fs::create_dir(dir.join("keys")).unwrap();
    fs::write(dir.join(name), PSK).unwrap();
    assert_eq!(stdout(&ssp(&["check", "-c", cfg])), "ok\n");
    // Nor is it hidden from a message.
    let out = Command::new(env!("CARGO_BIN_EXE_ssp"))
        .args(["check", "-c", name])
        .current_dir(&*dir)
        .output()
        .unwrap();
    assert!(stderr(&out).contains("parse: "), "{}", stderr(&out));
    fails(
        &["config", "set", "tcp.keepaliveInterval", "10s", "-c", cfg],
        "unknown field `keepaliveInterval`, expected one of ",
    );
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
        &["config", "set", "dns.strategy", "proxy", "-c", cfg],
        "expected one of `prefer_ipv6`, `prefer_ipv4`, `ipv4_only`, `ipv6_only`",
    );
    fails(
        &["config", "set", "listen.x", "1", "-c", cfg],
        "listen is a value: nothing is under it",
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

/// An edit through a symlink replaces the file it points to, in one step and
/// with the same mode and owner.
#[test]
fn config_edits_keep_the_link_the_mode_and_the_owner() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = scratch("config-replace");
    let file = dir.join("config.toml");
    let link = dir.join("link.toml");
    let text = config(free_port(), "info", "[tcp]\nidle_timeout = \"5m\"\n");
    fs::write(&file, &text).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    std::os::unix::fs::symlink(&file, &link).unwrap();
    // As root, give the file away to check the owner and group are kept.
    if fs::metadata(&file).unwrap().uid() == 0 {
        std::os::unix::fs::chown(&file, Some(65_534), Some(65_534)).unwrap();
    }
    let before = fs::metadata(&file).unwrap();

    let out = ssp(&[
        "config",
        "set",
        "tcp.idle_timeout",
        "10m",
        "-c",
        link.to_str().unwrap(),
    ]);
    assert_eq!(stdout(&out), "tcp.idle_timeout = \"10m\"\n");
    assert_eq!(read(&file), text.replace("\"5m\"", "\"10m\""));
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    let after = fs::metadata(&file).unwrap();
    assert_ne!(after.ino(), before.ino(), "written in place");
    assert_eq!(after.permissions().mode() & 0o777, 0o640);
    assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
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
        "still invalid with the edit, so left as it is: tcp.keepalive must be whole seconds",
    );
    fails(
        &["config", "set", "method", "bogus", "-c", cfg],
        "already invalid (tcp.keepalive must be whole seconds from 1s to 32767s), and with the edit, left as it is: ",
    );

    // A control socket that cannot be is mended, though no server is there to
    // reload.
    fs::write(&file, text.replace("control.sock", "")).unwrap();
    fails(&["check", "-c", cfg], "control.socket is empty");
    let mended = run(&["config", "set", "--reload", "control.socket", "c.sock"]);
    assert!(
        stdout(&mended).starts_with("control.socket = \"c.sock\"\nreload failed: "),
        "{}",
        stdout(&mended)
    );
    assert_eq!(stdout(&run(&["check"])), "ok\n");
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

/// An edit that only moves what is wrong to another line did not cause it.
#[test]
fn config_edit_is_not_blamed_for_a_fault_it_moves() {
    let dir = scratch("config-moved-fault");
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    let port = free_port();
    let twice = format!("listen = [\"127.0.0.1:{port}\", \"127.0.0.1:{port}\"]");
    let valid = config(port, "info", "");
    let (listen, rest) = valid.split_once('\n').unwrap();
    assert!(twice.starts_with(listen.trim_end_matches(']')));
    for (text, line, fault) in [
        (format!("{valid}[tcp]\nbogus = 1\n"), 13, "unknown field"),
        (
            rest.replacen("[control]", &format!("{twice}\n[control]"), 1),
            3,
            "are the same address",
        ),
    ] {
        fs::write(&file, &text).unwrap();
        let said = |out: &std::process::Output| {
            assert_eq!(out.status.code(), Some(1));
            let said = stderr(out);
            assert!(said.contains(fault), "{said}");
            said
        };
        let at = |line: usize| format!("line {line}, column ");
        let checked = said(&ssp(&["check", "-c", cfg]));
        assert!(checked.contains(&at(line)), "{checked}");
        let edited = said(&ssp(&["config", "unset", "psk", "-c", cfg]));
        assert!(edited.contains(&at(line - 1)), "{edited}");
        assert!(edited.contains("still invalid with the edit"), "{edited}");
        assert_eq!(read(&file), text);
    }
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

/// A key put into `psk_file` since the server read it is a change a reload
/// makes.
#[test]
fn config_diff_tells_another_key_in_the_psk_file() {
    let dir = scratch("config-psk-file");
    let file = dir.join("config.toml");
    let text = config(free_port(), "info", "[tcp]\nidle_timeout = \"5m\"\n")
        .replace(&format!("psk = \"{PSK}\""), "psk_file = \"psk\"");
    fs::write(&file, &text).unwrap();
    let key = dir.join("psk");
    fs::write(&key, format!("{PSK}\n")).unwrap();
    let run = |args: &[&str]| {
        let mut all = args.to_vec();
        all.extend(["-c", file.to_str().unwrap()]);
        ssp(&all)
    };
    let (log, _) = log_file(&dir);
    let mut server = Server::start(&file, &log, None);
    server.wait_until("the control socket", || dir.join("control.sock").exists());
    // The same timeout and the same key, written another way.
    fs::write(&file, text.replace("5m", "300s")).unwrap();
    fs::write(&key, PSK).unwrap();
    assert_eq!(stdout(&run(&["config", "diff"])), "no changes\n");

    let other = "AAAAAAAAAAAAAAAAAAAAAA==";
    fs::write(&key, other).unwrap();
    let diff = stdout(&run(&["config", "diff"]));
    let (from, to) = (ssp::mask::psk(PSK), ssp::mask::psk(other));
    assert_eq!(diff, format!("psk: \"{from}\" -> \"{to}\"\n"));
    let doctor = stdout(&run(&["doctor", "--no-probe"]));
    assert!(
        doctor.contains("1 key(s) differ from the file (psk)"),
        "{doctor}"
    );
    assert_eq!(stdout(&run(&["reload"])), "reloaded\n");
    assert_eq!(stdout(&run(&["config", "diff"])), "no changes\n");

    // No file at all: only a server yet to start may be given one.
    fs::remove_file(&key).unwrap();
    assert!(
        run(&["config", "set", "log.level", "warn"])
            .status
            .success()
    );
    let out = run(&["config", "diff", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let check = json(&out)["check"].clone();
    assert_eq!(check["ok"], false);
    let error = check["error"].as_str().unwrap();
    assert!(error.starts_with("psk_file: read "), "{error}");
    assert_eq!(check["warnings"], serde_json::json!([]));
    assert!(!run(&["reload"]).status.success());
    server.terminate();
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
        "dns.strategy",
        "prefer_ipv4",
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
        stdout(&run(&["config", "get", "--live", "dns.strategy"])),
        "prefer_ipv4\n"
    );
    assert_eq!(stdout(&run(&["config", "diff"])), "no changes\n");
    let live = json(&run(&["config", "show", "--live", "--json"]));
    assert_eq!(live["config"]["dns"]["strategy"], "prefer_ipv4");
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
    // A reload with no server: written, then reported, exit 3.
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
