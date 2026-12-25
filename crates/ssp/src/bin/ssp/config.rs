//! `ssp config`: configuration values by key path.

use std::{
    fmt::{self, Write as _},
    path::Path,
};

use serde::Serialize;
use ssp::{
    client,
    config::{Config, ConfigError},
    keys::{self, Change, Effective, KeyPath},
    proto::Request,
};

use crate::{
    cli::{ConfigCommand, ControlArgs},
    files::{self, Stamp},
    live,
    out::{Failure, Kind, Out},
};

pub(crate) fn dispatch(out: Out, command: ConfigCommand) -> Result<(), Failure> {
    match command {
        ConfigCommand::Show {
            control,
            live,
            reveal,
        } => show(out, &control, live, reveal),
        ConfigCommand::Get {
            control,
            live,
            reveal,
            key,
        } => get(out, &control, live, reveal, &key),
        ConfigCommand::Set {
            config,
            reload,
            key,
            value,
        } => edit(out, &config.config, reload, &key, Some(&value)),
        ConfigCommand::Unset {
            config,
            reload,
            key,
        } => edit(out, &config.config, reload, &key, None),
        ConfigCommand::Diff(control) => diff(out, &control),
    }
}

/// The configuration at `path`, valid.
pub(crate) fn load(path: &Path) -> Result<Config, Failure> {
    Config::load(path).map_err(|e| failure(path, &e))
}

/// A configuration error; the hint only when the file itself is missing,
/// not one it names.
pub(crate) fn failure(config: &Path, e: &ConfigError) -> Failure {
    let hint = match &e {
        ConfigError::Read { path, source } if *path == config.display().to_string() => hint(source),
        _ => "",
    };
    Failure::failed(format!("{e}{hint}"))
}

/// A hint for a configuration file that cannot be read: the default path is
/// often not the one meant.
pub(crate) fn hint(e: &std::io::Error) -> &'static str {
    if e.kind() == std::io::ErrorKind::NotFound {
        " (the configuration file is -c, else $SSP_CONFIG, else /etc/ssp/config.toml)"
    } else {
        ""
    }
}

/// `ssp config show`.
fn show(out: Out, control: &ControlArgs, live: bool, reveal: bool) -> Result<(), Failure> {
    let values = values(control, live, reveal)?;
    let text = keys::render(&values)?;
    out.emit(&values, |_, out| out.write_str(&text))
}

/// `ssp config get`.
fn get(
    out: Out,
    control: &ControlArgs,
    live: bool,
    reveal: bool,
    key: &str,
) -> Result<(), Failure> {
    #[derive(Serialize)]
    struct Got<'a> {
        key: String,
        value: &'a toml::Value,
        /// The file leaves it out.
        default: bool,
    }
    let key = parse_key(key)?;
    let values = values(control, live, reveal)?;
    let value = keys::get(&values.config, &key)?;
    let key = key.to_string();
    let default = values.defaults.contains(&key);
    out.emit(
        &Got {
            key,
            value,
            default,
        },
        |g, text| match g.value {
            toml::Value::String(s) => writeln!(text, "{s}"),
            toml::Value::Table(t) => match toml::to_string(t) {
                Ok(section) => text.write_str(&section),
                Err(_) => writeln!(text, "{t}"),
            },
            value => writeln!(text, "{value}"),
        },
    )
}

/// The values of the file, or with `live` those in force in the server.
fn values(control: &ControlArgs, live: bool, reveal: bool) -> Result<Effective, Failure> {
    if live {
        return live::ask(control, &Request::Config);
    }
    if control.socket.is_some() {
        return Err(Failure::usage(
            "--socket asks the running server: add --live",
        ));
    }
    let path = &control.config;
    keys::effective(&read(path)?, reveal).map_err(|e| at(path, e))
}

/// `ssp config set` and `unset`, done.
#[derive(Serialize)]
struct Edited {
    /// Lossy: JSON has no other form, and the file is written by then.
    path: String,
    key: String,
    #[serde(flatten)]
    edit: Edit,
    /// Null unless --reload.
    reload: Option<Reloaded>,
}

#[derive(Serialize)]
struct Edit {
    /// As it reads back from the file, a PSK masked; null for unset.
    value: Option<toml::Value>,
    /// Whether the file was rewritten.
    changed: bool,
    warnings: Vec<String>,
}

/// `ssp config set` with a value, `ssp config unset` without.
fn edit(
    out: Out,
    path: &Path,
    reload: bool,
    key: &str,
    value: Option<&str>,
) -> Result<(), Failure> {
    let key = parse_key(key)?;
    // Where the server reads requests now, before an edit can move it.
    let socket = if reload {
        Some(Config::control_socket(path).map_err(|e| failure(path, &e))?)
    } else {
        None
    };
    let edit = rewrite(path, &key, value)?;
    let (reload, failure) = socket.map_or((None, None), |socket| reload_now(&socket));
    let edited = Edited {
        path: path.to_string_lossy().into_owned(),
        key: key.to_string(),
        edit,
        reload,
    };
    out.emit(&edited, edited_text)?;
    failure.map_or(Ok(()), Err)
}

fn edited_text(e: &Edited, text: &mut String) -> fmt::Result {
    for warning in &e.edit.warnings {
        writeln!(text, "warning: {warning}")?;
    }
    match (&e.edit.value, e.edit.changed) {
        (Some(value), true) => writeln!(text, "{} = {value}", e.key),
        (Some(value), false) => writeln!(text, "{} = {value} (unchanged)", e.key),
        (None, true) => writeln!(text, "removed {}", e.key),
        (None, false) => writeln!(text, "{} is not in the file", e.key),
    }?;
    match &e.reload {
        Some(Reloaded { error: None, .. }) => writeln!(text, "reloaded"),
        Some(Reloaded {
            error: Some(error), ..
        }) => writeln!(text, "reload failed: {error}"),
        None => Ok(()),
    }
}

/// Sets `key` in the file at `path`, or removes it without a `value`: the
/// file is replaced only when the whole of it is then valid.
fn rewrite(path: &Path, key: &KeyPath, value: Option<&str>) -> Result<Edit, Failure> {
    let stamp = Stamp::of(path);
    let old = read(path)?;
    let (new, value) = match value {
        Some(value) => {
            let (new, landed) = keys::set(&old, key, given(value)?).map_err(|e| at(path, e))?;
            (Some(new), Some(landed))
        }
        None => (keys::unset(&old, key).map_err(|e| at(path, e))?, None),
    };
    let Some(new) = new.filter(|new| *new != old) else {
        return Ok(Edit {
            value,
            changed: false,
            warnings: Vec::new(),
        });
    };
    let warnings = validate(path, &old, &new, key)?;
    // Another edit since the read would be lost.
    if Stamp::of(path) != stamp {
        return Err(at(
            path,
            "changed while being edited; left as it is, run again",
        ));
    }
    // Replace the file a symlink points to.
    let target = std::fs::canonicalize(path).map_err(|e| at(path, e))?;
    files::replace_file(&target, new.as_bytes()).map_err(|e| at(&target, e))?;
    Ok(Edit {
        value,
        changed: true,
        warnings,
    })
}

/// The value given on the command line; `-` reads it from stdin, which
/// must not be a terminal.
fn given(value: &str) -> Result<toml_edit::Value, Failure> {
    let value = if value == "-" {
        use std::io::IsTerminal as _;
        // Typed at a terminal, a PSK would show on the screen.
        if std::io::stdin().is_terminal() {
            return Err(Failure::usage(
                "- reads the value from a pipe, and stdin is a terminal",
            ));
        }
        std::io::read_to_string(std::io::stdin())
            .map_err(|e| Failure::failed(format!("reading the value from stdin: {e}")))?
    } else {
        value.to_owned()
    };
    keys::parse_value(&value).map_err(|e| Failure::usage(e.to_string()))
}

/// Checks the edited text `new` of the file at `path`, read as `old`;
/// returns the warnings.
fn validate(path: &Path, old: &str, new: &str, key: &KeyPath) -> Result<Vec<String>, Failure> {
    let checked = Config::check(new, path).map_err(|e| match Config::check(old, path) {
        Err(old) if old.to_string() == e.to_string() => {
            at(path, format!("already invalid, so left as it is: {e}"))
        }
        Err(old) => at(
            path,
            format!("already invalid ({old}), and with the edit, left as it is: {e}"),
        ),
        Ok(_) => at(
            path,
            format!("left as it is, the edit would make it invalid: {e}"),
        ),
    })?;
    // Without the key, a change to it or to the method it must fit cannot be
    // checked, and `ssp check` would refuse what is written.
    if checked.key_unread.is_some() && KEY_SETTINGS.contains(&key.as_str()) {
        return Err(at(
            path,
            format!(
                "left as it is: psk_file cannot be read here, so a change to {key} cannot be checked; run as a user that can read it, or set psk_file to a file this user can read"
            ),
        ));
    }
    Ok(Vec::from_iter(checked.key_unread))
}

#[derive(Serialize)]
struct Reloaded {
    ok: bool,
    error: Option<String>,
}

/// Asks the server at `socket` to reload: the outcome to print and, when
/// it failed, how to exit after printing it.
fn reload_now(socket: &Path) -> (Option<Reloaded>, Option<Failure>) {
    match client::request::<()>(socket, &Request::Reload) {
        Ok(()) => (
            Some(Reloaded {
                ok: true,
                error: None,
            }),
            None,
        ),
        Err(e) => {
            let kind = if matches!(e, client::Error::Unreachable(_)) {
                Kind::Unreachable
            } else {
                Kind::Failed
            };
            (
                Some(Reloaded {
                    ok: false,
                    error: Some(e.to_string()),
                }),
                Some(Failure::reported(kind)),
            )
        }
    }
}

/// `ssp config diff`: fails, after printing, when the file would not load.
fn diff(out: Out, control: &ControlArgs) -> Result<(), Failure> {
    #[derive(Serialize)]
    struct Diffed {
        /// `from` is the running server's value, `to` the file's.
        changes: Vec<Change>,
        check: Checked,
    }
    #[derive(Serialize)]
    struct Checked {
        /// A reload would load the file.
        ok: bool,
        error: Option<String>,
        warnings: Vec<String>,
    }
    let running: Effective = live::ask(control, &Request::Config)?;
    let path = &control.config;
    let text = read(path)?;
    let file = keys::effective(&text, false).map_err(|e| at(path, e))?;
    let check = match Config::check(&text, path) {
        Ok(checked) => Checked {
            ok: true,
            error: None,
            warnings: Vec::from_iter(checked.key_unread),
        },
        Err(e) => Checked {
            ok: false,
            error: Some(e.to_string()),
            warnings: Vec::new(),
        },
    };
    let ok = check.ok;
    let diffed = Diffed {
        changes: keys::diff(&running.config, &file.config),
        check,
    };
    out.emit(&diffed, |d, text| {
        let shown = |value: &Option<toml::Value>| {
            value
                .as_ref()
                .map_or_else(|| "(unset)".to_owned(), ToString::to_string)
        };
        for c in &d.changes {
            writeln!(text, "{}: {} -> {}", c.key, shown(&c.from), shown(&c.to))?;
        }
        if d.changes.is_empty() {
            text.push_str("no changes\n");
        }
        for warning in &d.check.warnings {
            writeln!(text, "warning: {warning}")?;
        }
        if let Some(error) = &d.check.error {
            writeln!(text, "a reload would fail: {error}")?;
        }
        Ok(())
    })?;
    if !ok {
        return Err(Failure::reported(Kind::Failed));
    }
    Ok(())
}

/// The keys that set the PSK and the method it must fit.
const KEY_SETTINGS: [&str; 3] = ["method", "psk", "psk_file"];

fn parse_key(key: &str) -> Result<KeyPath, Failure> {
    key.parse()
        .map_err(|e: keys::Error| Failure::usage(e.to_string()))
}

fn read(path: &Path) -> Result<String, Failure> {
    std::fs::read_to_string(path).map_err(|source| {
        failure(
            path,
            &ConfigError::Read {
                path: path.display().to_string(),
                source,
            },
        )
    })
}

fn at(path: &Path, e: impl std::fmt::Display) -> Failure {
    Failure::failed(format!("{}: {e}", path.display()))
}
