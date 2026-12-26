//! `ssp doctor`: every check an operator would run by hand, each passed,
//! warned or failed with what to do about it.

use std::{
    fmt::Write as _,
    io,
    os::unix::fs::MetadataExt as _,
    path::{Component, Path, PathBuf},
};

use serde::Serialize;
use ssp::{
    client,
    config::{self, Checked, Config},
    keys::{self, Effective},
    proto::{DnsAnswer, LogLevels, Request, Status as ServerStatus},
};

use crate::{
    out::{self, Failure, Out},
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
            detail: out::without_key(&detail.into()),
        });
    }
}

/// `ssp doctor`: fails, after printing, when any check failed.
pub(crate) fn doctor(out: Out, path: &Path, probe: bool) -> Result<(), Failure> {
    let mut report = Report::default();
    run(&mut report, path, probe);
    let failed = report.fail > 0;
    out.emit(&report, |r, text| {
        for c in &r.checks {
            let status = match c.status {
                Status::Pass => "pass",
                Status::Warn => "warn",
                Status::Fail => "FAIL",
                Status::Skip => "skip",
            };
            writeln!(text, "{status}  {:<16} {}", c.name, c.detail)?;
        }
        writeln!(
            text,
            "{} passed, {} warned, {} failed, {} skipped",
            r.pass, r.warn, r.fail, r.skip
        )
    })?;
    if failed {
        Err(Failure::reported())
    } else {
        Ok(())
    }
}

fn run(report: &mut Report, path: &Path, probe: bool) {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) => {
            let hint = crate::config::hint(&e);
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
    report.add(
        "config",
        Status::Pass,
        format!("{} is valid", path.display()),
    );
    psk(report, &checked, path);
    clock(report);
    if let Some(taken) = crate::config::control_taken(&checked.config) {
        report.add("control socket", Status::Warn, taken);
    }
    let (warnings, fatal) = ssp::check_nameservers(&checked.config.dns);
    for warning in warnings {
        report.add("nameservers", Status::Warn, warning);
    }
    if let Some(fatal) = fatal {
        report.add("nameservers", Status::Fail, fatal);
    }
    match &checked.config.control {
        None => report.add(
            "server",
            Status::Warn,
            "control.socket is not set: status, reload and the runtime commands are unavailable",
        ),
        Some(socket) => server(report, socket, path, &text, &checked),
    }
    if probe {
        round_trips(report, &checked);
    }
}

/// `ssp probe` with the file's own settings.
fn round_trips(report: &mut Report, checked: &Checked) {
    if checked.key_unread.is_some() {
        report.add("probe", Status::Skip, "the PSK file could not be read");
        return;
    }
    let options = match probe::Options::from_config(&checked.config, None) {
        Ok(options) => options,
        Err(e) => {
            report.add("probe", Status::Skip, e);
            return;
        }
    };
    let probed = probe::probe(&checked.config.psk, &options);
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

/// Clients whose timestamps are more than `MAX_TIME_DIFF` off the server's
/// are refused (SIP022), so the server's clock has to be right too: one
/// drifted that far refuses every client.
fn clock(report: &mut Report) {
    match ssp_net::clock_synchronized() {
        Ok(true) => report.add("clock", Status::Pass, "the system clock is synchronized"),
        Ok(false) => report.add(
            "clock",
            Status::Warn,
            format!(
                "the system clock is not synchronized (as timedatectl judges it): \
                 once it drifts more than {} s every client is refused \
                 (reason=timestamp); turn on NTP, as with timedatectl set-ntp true",
                ss2022::MAX_TIME_DIFF
            ),
        ),
        Err(e) => report.add("clock", Status::Skip, format!("adjtimex: {e}")),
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
    match &checked.config.psk_file {
        None => inline_psk(report, path),
        Some(file) if checked.key_unread.is_some() => {
            unread_psk(report, file, config::read_psk_file(file));
        }
        Some(file) => {
            let credential = std::fs::canonicalize(file).is_ok_and(|p| is_credential(&p));
            match std::fs::metadata(file) {
                Ok(meta) => {
                    let (status, detail) = psk_mode(file, credential, meta.mode());
                    report.add("psk", status, detail);
                }
                Err(e) => report.add("psk", Status::Warn, format!("{}: {e}", file.display())),
            }
        }
    }
}

/// The configuration file is the key file.
fn inline_psk(report: &mut Report, path: &Path) {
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
}

/// A `psk_file` this process cannot read, and what reading it again came to.
/// A lack of permission may be this process's alone, and systemd credentials
/// exist only while the unit runs; anything else stops the server from loading
/// the file too.
fn unread_psk(report: &mut Report, file: &Path, again: io::Result<String>) {
    let (status, hint) = match again {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => (
            Status::Warn,
            format!("{e}: run as root, or check it as the service user"),
        ),
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                && is_credential(&target(file))
                && target(file).parent().is_some_and(|dir| !dir.exists()) =>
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

/// The path `file` is a link to, over as many links as there are; `file` if it is
/// none. What it leads to need not be there: the rest is resolved from where
/// there is something.
fn target(file: &Path) -> PathBuf {
    let mut at = file.to_owned();
    // As many as the kernel follows.
    for _ in 0..40 {
        let Ok(to) = std::fs::read_link(&at) else {
            break;
        };
        at = at.parent().unwrap_or(&at).join(to);
    }
    let resolved = at.ancestors().find_map(|there| {
        let rest = at.strip_prefix(there).ok()?;
        Some(std::fs::canonicalize(there).ok()?.join(rest))
    });
    resolved.unwrap_or(at)
}

/// A systemd credential path (`/run/credentials/<unit>/<name>`, or through
/// `/var/run`, the same directory): systemd gives it mode 0440 in a directory
/// only the unit's user can enter, so its group bits say nothing.
fn is_credential(file: &Path) -> bool {
    let below = |dir| file.strip_prefix(dir).ok();
    let Some(credential) = below("/run/credentials").or_else(|| below("/var/run/credentials"))
    else {
        return false;
    };
    let parts: Vec<Component<'_>> = credential.components().collect();
    matches!(parts[..], [Component::Normal(_), Component::Normal(_)])
}

/// The running server: alive, on this file, `text` as `checked`, DNS working.
fn server(report: &mut Report, socket: &Path, path: &Path, text: &str, checked: &Checked) {
    let status: ServerStatus = match client::request(socket, &Request::Status) {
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
    let same_file = status.config.as_ref().is_none_or(|running| {
        std::fs::canonicalize(path)
            .is_ok_and(|path| std::fs::canonicalize(running).is_ok_and(|running| running == path))
    });
    let configured = log_level(report, socket);
    if let Some(running) = &status.config
        && Path::new(running).is_relative()
    {
        report.add(
            "config in force",
            Status::Warn,
            format!(
                "the server runs {running} of a directory that is gone, so a reload fails: \
                 restart it"
            ),
        );
    } else if same_file {
        config_in_force(report, socket, text, checked, configured);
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
    dns(report, socket);
}

/// A lookup through the running server's resolver.
fn dns(report: &mut Report, socket: &Path) {
    let lookup = Request::DnsLookup {
        name: "example.com".to_owned(),
        family: None,
    };
    let answers = match client::request::<DnsAnswer>(socket, &lookup) {
        Ok(answer) => answer.answers,
        Err(e) => {
            report.add("dns", Status::Fail, e.to_string());
            return;
        }
    };
    let addrs: usize = answers.iter().map(|a| a.addrs.len()).sum();
    if addrs > 0 {
        report.add(
            "dns",
            Status::Pass,
            format!("example.com: {addrs} address(es) through the server's resolver"),
        );
        return;
    }
    let errors: Vec<String> = answers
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

/// A temporary log level, reported on its own: a reload, which applies the
/// file, also drops it. `None` when the levels are unknown.
fn log_level(report: &mut Report, socket: &Path) -> Option<LogLevels> {
    let levels: LogLevels = match client::request(socket, &Request::LogLevel { level: None }) {
        Ok(levels) => levels,
        Err(e) => {
            report.add("log level", Status::Fail, e.to_string());
            return None;
        }
    };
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

/// Whether the server runs the file as it stands, a temporary log level
/// aside.
fn config_in_force(
    report: &mut Report,
    socket: &Path,
    text: &str,
    checked: &Checked,
    levels: Option<LogLevels>,
) {
    let mut running = match client::request::<Effective>(socket, &Request::Config) {
        Ok(running) => running,
        Err(e) => {
            report.add("config in force", Status::Fail, e.to_string());
            return;
        }
    };
    let file = match keys::effective(text, false) {
        Ok(file) => Effective {
            file_psk: checked.file_psk(),
            ..file
        },
        Err(e) => {
            report.add("config in force", Status::Fail, e.to_string());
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
        running.set_log_level(levels.configured);
    }
    let changes = keys::diff(&running, &file);
    if changes.is_empty() {
        report.add(
            "config in force",
            Status::Pass,
            format!("the server runs this file as it is{}", key_caveat(checked)),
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

/// What the values of a file, the same as those in force, leave open about the
/// key.
fn key_caveat(file: &Checked) -> &'static str {
    let Some(psk_file) = &file.config.psk_file else {
        return "";
    };
    if is_credential(&target(psk_file)) {
        // A copy: what it was made from may have changed since.
        ", with the key systemd read when it started the service"
    } else if file.key_unread.is_some() {
        ", unless psk_file holds another key now"
    } else {
        ""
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
    fn a_key_only_this_process_cannot_read_warns() {
        for (kind, status) in [
            (io::ErrorKind::PermissionDenied, Status::Warn),
            (io::ErrorKind::NotFound, Status::Fail),
            (io::ErrorKind::InvalidData, Status::Fail),
        ] {
            let mut report = Report::default();
            unread_psk(&mut report, Path::new("/etc/ssp/psk"), Err(kind.into()));
            assert_eq!(report.checks[0].status, status, "{kind}");
        }
    }

    #[test]
    fn a_key_that_may_have_changed_is_said_to() {
        let caveat = |psk: &str, read: bool| {
            let text =
                format!("listen = [\"[::]:8388\"]\nmethod = \"2022-blake3-aes-128-gcm\"\n{psk}\n");
            let checked = Config::check(&text, Path::new("/nonexistent/config.toml")).unwrap();
            key_caveat(&Checked {
                key_unread: checked.key_unread.filter(|_| !read),
                ..checked
            })
        };
        assert_eq!(caveat("psk = \"AAAAAAAAAAAAAAAAAAAAAA==\"", true), "");
        assert_eq!(caveat("psk_file = \"psk\"", true), "");
        assert!(caveat("psk_file = \"psk\"", false).contains("unless"));
        for read in [true, false] {
            let credential = "psk_file = \"/run/credentials/ssp.service/psk\"";
            assert!(caveat(credential, read).contains("systemd"));
        }
    }

    #[test]
    fn credential_paths_are_under_a_unit_directory() {
        for yes in [
            "/run/credentials/ssp.service/psk",
            "/run/credentials/ssp.service/./psk",
            "/var/run/credentials/ssp.service/psk",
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
