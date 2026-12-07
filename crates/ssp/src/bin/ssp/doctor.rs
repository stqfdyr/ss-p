//! `ssp doctor`: every check an operator would run by hand, each passed,
//! warned or failed with what to do about it.

use std::{
    fmt::Write as _,
    os::unix::fs::MetadataExt as _,
    path::{Component, Path},
};

use serde::Serialize;
use ssp::{
    config::{self, Checked, Config},
    control::{
        self, DnsAnswer, LogLevels, Request, RuleSetKind, RuleSets, Status as ServerStatus,
        UpdateResult,
    },
    fetch,
    keys::{self, Effective},
};

use crate::{
    out::{Failure, Out},
    probe,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Pass,
    Warn,
    Fail,
    /// Could not be checked; the detail says why.
    Skip,
}

#[derive(Debug, Serialize)]
struct Check {
    name: String,
    status: Status,
    detail: String,
}

#[derive(Debug, Default, Serialize)]
struct Report {
    checks: Vec<Check>,
    pass: usize,
    warn: usize,
    fail: usize,
    skip: usize,
}

impl Report {
    fn add(&mut self, name: impl Into<String>, status: Status, detail: impl Into<String>) {
        *match status {
            Status::Pass => &mut self.pass,
            Status::Warn => &mut self.warn,
            Status::Fail => &mut self.fail,
            Status::Skip => &mut self.skip,
        } += 1;
        self.checks.push(Check {
            name: name.into(),
            status,
            detail: detail.into(),
        });
    }
}

/// `ssp doctor`: fails, after printing, when any check failed.
pub(crate) fn doctor(out: Out, path: &Path, probe: bool) -> Result<(), Failure> {
    let mut report = Report::default();
    run(&mut report, path, probe);
    let failed = report.fail > 0;
    out.emit(&report, |r| {
        let mut text = String::new();
        for c in &r.checks {
            let status = match c.status {
                Status::Pass => "pass",
                Status::Warn => "warn",
                Status::Fail => "FAIL",
                Status::Skip => "skip",
            };
            let _ = writeln!(text, "{status}  {:<16} {}", c.name, c.detail);
        }
        let _ = writeln!(
            text,
            "{} passed, {} warned, {} failed, {} skipped",
            r.pass, r.warn, r.fail, r.skip
        );
        text
    })?;
    if failed {
        Err(Failure::Reported)
    } else {
        Ok(())
    }
}

fn run(report: &mut Report, path: &Path, probe: bool) {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) => {
            let hint = crate::config_hint(&e);
            report.add(
                "config",
                Status::Fail,
                format!("{}: {e}{hint}", path.display()),
            );
            return;
        }
    };
    let checked = match Config::check(&text, path) {
        Ok(checked) => checked,
        Err(e) => {
            report.add("config", Status::Fail, format!("{}: {e}", path.display()));
            return;
        }
    };
    let config = &checked.config;
    report.add(
        "config",
        Status::Pass,
        format!("{} is valid", path.display()),
    );
    for warning in &config.route.warnings {
        report.add("config", Status::Warn, warning.clone());
    }
    psk(report, &checked, path);
    tls(report, config);
    match &config.control {
        None => report.add(
            "server",
            Status::Warn,
            "control.socket is not set: status, reload and the runtime commands are unavailable",
        ),
        Some(socket) => server(report, socket, path, &text),
    }
    if !probe {
        return;
    }
    if !checked.key_checked {
        report.add("probe", Status::Skip, "the PSK file could not be read");
        return;
    }
    let options = match probe::Options::from_config(config, None) {
        Ok(options) => options,
        Err(e) => {
            report.add("probe", Status::Skip, e);
            return;
        }
    };
    let probed = probe::probe(&config.psk, &options);
    for (name, leg) in [("probe tcp", &probed.tcp), ("probe udp", &probed.udp)] {
        match leg {
            Some(leg) => report.add(
                name,
                leg_status(leg),
                format!(
                    "{} via {}: {}",
                    probed.server,
                    probed.target,
                    leg.summary(&probed.name)
                ),
            ),
            None => report.add(name, Status::Skip, "udp.enabled = false"),
        }
    }
}

/// A round trip through the server that brought back no address still
/// shows the server works; what the DNS server said is worth a look.
fn leg_status(leg: &probe::Leg) -> Status {
    match (leg.ok, &leg.note) {
        (false, _) => Status::Fail,
        (true, Some(_)) => Status::Warn,
        (true, None) => Status::Pass,
    }
}

/// Who can get at the key: group and others should have no access at all,
/// except systemd credentials whose directory already isolates them.
fn psk(report: &mut Report, checked: &Checked, path: &Path) {
    let text: Option<toml::Table> = checked.config.text.as_str().parse().ok();
    let file = text
        .as_ref()
        .and_then(|t| t.get("psk_file"))
        .and_then(toml::Value::as_str);
    let Some(file) = file else {
        // Inline: the configuration file is the key file.
        match std::fs::metadata(path) {
            Ok(meta) if meta.mode() & 0o077 != 0 => report.add(
                "psk",
                Status::Warn,
                format!(
                    "the PSK is inline and {} is open to group or others (mode {:o}): \
                     move it to psk_file, or make the file 0600",
                    path.display(),
                    meta.mode() & 0o777
                ),
            ),
            Ok(_) => report.add(
                "psk",
                Status::Pass,
                "inline, in a file only its owner can open",
            ),
            Err(e) => report.add("psk", Status::Warn, format!("{}: {e}", path.display())),
        }
        return;
    };
    let file = path.parent().unwrap_or_else(|| Path::new(".")).join(file);
    if !checked.key_checked {
        // A lack of permission may be this process's alone, and systemd
        // credentials exist only while the unit runs; anything else stops
        // the server from loading the file too.
        let (status, hint) = match config::read_psk_file(&file) {
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => (
                Status::Warn,
                format!("{e}: run as root, or check it as the service user"),
            ),
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && is_credential(&file)
                    && file.parent().is_some_and(|dir| !dir.exists()) =>
            {
                (
                    Status::Skip,
                    format!("{e}: systemd provides it only while the unit runs"),
                )
            }
            Err(e) => (Status::Fail, e.to_string()),
            Ok(_) => (
                Status::Fail,
                "unreadable when the configuration was checked".to_owned(),
            ),
        };
        report.add("psk", status, format!("{}: {hint}", file.display()));
        return;
    }
    let credential = std::fs::canonicalize(&file).is_ok_and(|p| is_credential(&p));
    match std::fs::metadata(&file) {
        Ok(meta) => {
            let (status, detail) = psk_mode(&file, credential, meta.mode());
            report.add("psk", status, detail);
        }
        Err(e) => report.add("psk", Status::Warn, format!("{}: {e}", file.display())),
    }
}

/// Evaluates the mode of a `psk_file`. Systemd credentials live in a unit
/// directory only the unit's user can enter and are created 0440, so only
/// their others bits matter.
fn psk_mode(file: &Path, credential: bool, mode: u32) -> (Status, String) {
    let open = if credential { 0o007 } else { 0o077 };
    if mode & open != 0 {
        let detail = if credential {
            format!(
                "{} is open to others (mode {:o})",
                file.display(),
                mode & 0o777
            )
        } else {
            format!(
                "{} is open to group or others (mode {:o}): make it 0600",
                file.display(),
                mode & 0o777
            )
        };
        return (Status::Warn, detail);
    }
    let detail = if credential {
        format!(
            "{} is a systemd credential closed to others",
            file.display()
        )
    } else {
        format!("{} can be opened only by its owner", file.display())
    };
    (Status::Pass, detail)
}

/// A systemd credential path (`/run/credentials/<unit>/<name>`): systemd
/// gives it mode 0440 in a directory only the unit's user can enter, so its
/// group bits say nothing.
fn is_credential(file: &Path) -> bool {
    let mut parts = file.components();
    matches!(
        (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ),
        (
            Some(Component::RootDir),
            Some(Component::Normal(run)),
            Some(Component::Normal(creds)),
            Some(Component::Normal(_)),
            Some(Component::Normal(_)),
        ) if run == "run" && creds == "credentials"
    ) && parts.next().is_none()
}

/// The CA bundle, when a rule-set is downloaded over HTTPS.
fn tls(report: &mut Report, config: &Config) {
    if !config.route.remotes.iter().any(|r| r.url.https) {
        return;
    }
    match fetch::tls_connector(fetch::CA_BUNDLE) {
        Ok(_) => report.add("tls", Status::Pass, format!("{} loads", fetch::CA_BUNDLE)),
        Err(e) => report.add(
            "tls",
            Status::Fail,
            format!("{e}: remote rule-sets cannot be downloaded"),
        ),
    }
}

/// The running server: alive, on this file, rule-sets current, DNS working.
fn server(report: &mut Report, socket: &Path, path: &Path, text: &str) {
    let status: ServerStatus = match control::request(socket, &Request::Status) {
        Ok(status) => status,
        Err(e) => {
            report.add("server", Status::Fail, e.to_string());
            return;
        }
    };
    report.add(
        "server",
        Status::Pass,
        format!(
            "ssp {} running, pid {}, up {}s",
            status.version, status.pid, status.uptime_secs
        ),
    );
    if let Some(error) = &status.reloads.last_error {
        report.add(
            "reload",
            Status::Warn,
            format!("the last reload failed: {error}"),
        );
    }
    let same_file = server_file(&status).is_none_or(|running| {
        std::fs::canonicalize(path)
            .is_ok_and(|path| std::fs::canonicalize(&running).is_ok_and(|running| running == path))
    });
    let configured = log_level(report, socket);
    if same_file {
        config_in_force(report, socket, text, configured);
    } else {
        report.add(
            "config in force",
            Status::Warn,
            format!(
                "the server runs {}, not {}: a reload re-reads its own file",
                status.config.as_deref().unwrap_or_default(),
                path.display()
            ),
        );
    }
    match control::request::<RuleSets>(socket, &Request::RuleSets) {
        Ok(sets) => rule_sets(report, &sets),
        Err(e) => report.add("rule-sets", Status::Fail, e.to_string()),
    }
    let lookup = Request::DnsLookup {
        name: "example.com".to_owned(),
        family: None,
    };
    match control::request::<DnsAnswer>(socket, &lookup) {
        Ok(answer) => {
            let addrs: usize = answer.answers.iter().map(|a| a.addrs.len()).sum();
            if addrs > 0 {
                report.add(
                    "dns",
                    Status::Pass,
                    format!("example.com: {addrs} address(es) through the server's resolver"),
                );
            } else {
                let errors: Vec<String> = answer
                    .answers
                    .iter()
                    .filter_map(|a| a.error.as_ref().map(|e| format!("{:?}: {e}", a.family)))
                    .collect();
                let why = if errors.is_empty() {
                    "the name has no address (a negative answer)".to_owned()
                } else {
                    errors.join("; ")
                };
                report.add("dns", Status::Fail, format!("example.com: {why}"));
            }
        }
        Err(e) => report.add("dns", Status::Fail, e.to_string()),
    }
}

/// The file the server reads on reload; a relative path is the server's,
/// resolved against its working directory. `None` when that is unknown.
fn server_file(status: &ServerStatus) -> Option<std::path::PathBuf> {
    let file = Path::new(status.config.as_deref()?);
    if file.is_absolute() {
        return Some(file.to_owned());
    }
    let cwd = std::fs::read_link(format!("/proc/{}/cwd", status.pid)).ok()?;
    Some(cwd.join(file))
}

/// A temporary log level, reported on its own: a reload, which applies the
/// file, also drops it. `None` when the levels are unknown.
fn log_level(report: &mut Report, socket: &Path) -> Option<LogLevels> {
    match control::request::<LogLevels>(socket, &Request::LogLevel { level: None }) {
        Ok(levels) => {
            if levels.level != levels.configured {
                report.add(
                    "log level",
                    Status::Warn,
                    format!(
                        "{} for now, {} configured: until the next reload (ssp log level {})",
                        levels.level.name(),
                        levels.configured.name(),
                        levels.configured.name()
                    ),
                );
            }
            Some(levels)
        }
        Err(e) => {
            report.add("log level", Status::Fail, e.to_string());
            None
        }
    }
}

/// Whether the server runs the file as it stands, a temporary log level
/// aside.
fn config_in_force(report: &mut Report, socket: &Path, text: &str, levels: Option<LogLevels>) {
    let mut running = match control::request::<Effective>(socket, &Request::Config) {
        Ok(running) => running,
        Err(e) => {
            report.add("config in force", Status::Fail, e.to_string());
            return;
        }
    };
    let file = match keys::effective(text, false) {
        Ok(file) => file,
        Err(e) => {
            report.add("config in force", Status::Fail, e);
            return;
        }
    };
    let Some(levels) = levels else {
        report.add(
            "config in force",
            Status::Skip,
            "the log level in force is unknown",
        );
        return;
    };
    if levels.level != levels.configured {
        running.overlay(&["log", "level"], levels.configured.name().into());
    }
    let changes = keys::diff(&running.config, &file.config);
    if changes.is_empty() {
        report.add(
            "config in force",
            Status::Pass,
            "the server runs this file as it is (the contents of psk_file and of local \
             rule-set files are not compared)",
        );
    } else {
        let keys: Vec<&str> = changes.iter().map(|c| c.key.as_str()).collect();
        report.add(
            "config in force",
            Status::Warn,
            format!(
                "{} key(s) differ from the file ({}): ssp config diff shows how, \
                 ssp reload applies them",
                keys.len(),
                keys.join(", ")
            ),
        );
    }
}

fn rule_sets(report: &mut Report, sets: &RuleSets) {
    let mut fine = 0;
    for set in &sets.rule_sets {
        let name = format!("rule-set {}", set.tag);
        match (set.kind, set.last_result, &set.error, set.loaded_at) {
            (_, Some(UpdateResult::Failed), error, loaded) => report.add(
                name,
                Status::Warn,
                format!(
                    "the last check failed: {}; {}",
                    error.as_deref().unwrap_or("no reason given"),
                    if loaded.is_some() {
                        "the rules loaded before stay in force"
                    } else {
                        "matching nothing"
                    }
                ),
            ),
            (RuleSetKind::Remote, _, _, None) => report.add(
                name,
                Status::Warn,
                "not downloaded yet: matching nothing (ssp rule-set update)",
            ),
            _ => fine += 1,
        }
    }
    if fine > 0 {
        report.add(
            "rule-sets",
            Status::Pass,
            format!("{fine} of {} in force", sets.rule_sets.len()),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reply_without_an_address_warns() {
        let leg = |ok, note: Option<&str>| probe::Leg {
            ok,
            ms: ok.then_some(1),
            addrs: Vec::new(),
            note: note.map(str::to_owned),
            error: (!ok).then(|| "no reply".to_owned()),
        };
        assert_eq!(leg_status(&leg(true, None)), Status::Pass);
        assert_eq!(
            leg_status(&leg(true, Some("the DNS server answered, but rcode 2"))),
            Status::Warn
        );
        assert_eq!(leg_status(&leg(false, None)), Status::Fail);
    }

    #[test]
    fn credential_paths_are_under_a_unit_directory() {
        for yes in [
            "/run/credentials/ssp.service/psk",
            "/run/credentials/ssp.service/./psk",
        ] {
            assert!(is_credential(Path::new(yes)), "{yes}");
        }
        for no in [
            "/run/credentials",
            "/run/credentials/psk",
            "/run/credentials/ssp.service/sub/psk",
            "/run/credentials/../etc/ssp/psk",
            "/run/credentials/ssp.service/../psk",
            "/run/credentials/ssp.service/psk/..",
            "/run/credentials-other/ssp.service/psk",
            "run/credentials/ssp.service/psk",
        ] {
            assert!(!is_credential(Path::new(no)), "{no}");
        }
    }

    #[test]
    fn credential_mode_checks_only_others() {
        let cred = Path::new("/run/credentials/ssp.service/psk");
        for mode in [0o100_440, 0o100_400] {
            let (status, detail) = psk_mode(cred, true, mode);
            assert_eq!(status, Status::Pass, "{mode:o}");
            assert!(detail.contains("systemd credential"), "{detail}");
        }
        for (mode, shown) in [(0o100_444, "mode 444"), (0o100_401, "mode 401")] {
            let (status, detail) = psk_mode(cred, true, mode);
            assert_eq!(status, Status::Warn, "{mode:o}");
            assert!(detail.contains("open to others"), "{detail}");
            assert!(detail.contains(shown), "{detail}");
            assert!(!detail.contains("0600"), "{detail}");
        }
        let regular = Path::new("/etc/ssp/psk");
        assert_eq!(psk_mode(regular, false, 0o100_600).0, Status::Pass);
        assert_eq!(psk_mode(regular, false, 0o100_400).0, Status::Pass);
        for (mode, shown) in [
            (0o100_440, "mode 440"),
            (0o100_640, "mode 640"),
            (0o100_604, "mode 604"),
        ] {
            let (status, detail) = psk_mode(regular, false, mode);
            assert_eq!(status, Status::Warn, "{mode:o}");
            assert!(detail.contains("group or others"), "{detail}");
            assert!(detail.contains(shown), "{detail}");
            assert!(detail.contains("make it 0600"), "{detail}");
        }
    }
}
