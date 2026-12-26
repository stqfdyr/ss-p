//! Commands that need no server: usage, exit codes, generate, share.

use std::{fs, path::Path, process::Command};

use ss2022::{Method, Psk};

use crate::{AES_128, AES_256, PSK, config, exits, json, misused, scratch, ssp, stderr, stdout};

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
    for args in [&["check"][..], &["status"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_ssp"))
            .args(args)
            .env("SSP_CONFIG", missing)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let err = stderr(&out);
        assert!(err.contains(missing) && err.contains("SSP_CONFIG"), "{err}");
    }
    let report = stdout(&ssp(&["doctor", "--no-probe", "-c", missing]));
    assert!(
        report.contains(missing) && report.contains("SSP_CONFIG"),
        "{report}"
    );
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
        "dns lookup",
        "log top",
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

#[test]
fn share_prints_a_sip002_link() {
    let dir = scratch("share");
    let file = dir.join("config.toml");
    let cfg = file.to_str().unwrap();
    fs::write(&file, config(8388, "info", "")).unwrap();
    misused(&["share", "-c", cfg], "--host");
    // Which of two ports clients reach is not for ssp to say.
    fs::write(
        &file,
        config(8388, "info", "").replace("\"127.0.0.1:8388\"", "\"[::]:8389\", \"192.0.2.7:8390\""),
    )
    .unwrap();
    let mut args = vec!["share", "-c", cfg, "--host", "203.0.113.5"];
    misused(
        &args,
        "listen has no single fixed port ([::]:8389, 192.0.2.7:8390): give --port",
    );
    args.extend(["--port", "8390"]);
    let given = ssp(&args);
    assert_eq!(stderr(&given), "");
    let given = stdout(&given);
    assert!(given.contains("@203.0.113.5:8390\n"), "{given}");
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
    for (option, addr, error) in [
        ("--server", "[fe80::1]:8388", "add its interface index"),
        ("--server", "[fe80::1%eth0]:8388", "given by its index"),
        ("--server", "224.0.0.1:8388", "multicast"),
        ("--server", "127.0.0.1:0", "port 0"),
        ("--target", "255.255.255.255:53", "broadcast"),
        ("--target", "192.0.2.1:0", "port 0"),
    ] {
        misused(&["probe", "-c", cfg, option, addr], error);
    }
    let hidden = stdout(&ssp(&["share", "-c", cfg, "--host", "203.0.113.5"]));
    assert!(
        hidden.starts_with(&format!("ss://{AES_128}:<hidden sha256:")),
        "{hidden}"
    );
    assert!(
        !hidden.contains(PSK) && !hidden.contains("MDEy"),
        "{hidden}"
    );
    assert!(
        hidden.ends_with("\nthe PSK is hidden: --reveal prints a link clients can import\n"),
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
    // The one listener is on IPv4 loopback.
    let warning = |port: u16| {
        format!(
            "no listen address takes connections to [2001:db8::1]:{port}: clients get through only if something forwards them"
        )
    };
    assert_eq!(shared["warnings"], serde_json::json!([warning(443)]));
    let args = ["share", "-c", cfg, "--host", "2001:db8::1", "--reveal"];
    let warned = ssp(&args);
    assert_eq!(stderr(&warned), format!("warning: {}\n", warning(8388)));
    assert_eq!(stdout(&warned).lines().count(), 1);
}
