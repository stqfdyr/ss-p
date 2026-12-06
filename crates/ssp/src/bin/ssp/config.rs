//! `ssp config`: configuration values by key path.

use std::{fmt::Write as _, path::Path};

use serde::Serialize;
use ssp::{
    config::{Config, ConfigError, Stamp},
    control::{self, Request},
    keys::{self, Change, Effective, KeyPath, Segment},
};

use crate::{
    cli::{ConfigCommand, ControlArgs},
    files, live,
    out::{Failure, Out},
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

/// `ssp config show`.
fn show(out: Out, control: &ControlArgs, live: bool, reveal: bool) -> Result<(), Failure> {
    let values = values(control, live, reveal)?;
    let text = keys::render(&values).map_err(Failure::Failed)?;
    out.emit(&values, |_| text)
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
    let value = keys::get(&values.config, &key).map_err(Failure::Failed)?;
    let key = key.to_string();
    let default = values.defaults.contains(&key);
    out.emit(
        &Got {
            key,
            value,
            default,
        },
        |g| match g.value {
            toml::Value::String(s) => format!("{s}\n"),
            toml::Value::Table(t) => toml::to_string(t).unwrap_or_else(|_| format!("{t}\n")),
            value => format!("{value}\n"),
        },
    )
}

/// The values of the file, or with `live` those in force in the server.
fn values(control: &ControlArgs, live: bool, reveal: bool) -> Result<Effective, Failure> {
    if live {
        return live::ask(control, &Request::Config);
    }
    if control.socket.is_some() {
        return Err(Failure::Usage(
            "--socket asks the running server: add --live".to_owned(),
        ));
    }
    let path = &control.config;
    keys::effective(&read(path)?, reveal).map_err(|e| at(path, e))
}

/// `ssp config set` with a value, `ssp config unset` without: the file is
/// replaced only when the whole of it is then valid.
fn edit(
    out: Out,
    path: &Path,
    reload: bool,
    key: &str,
    value: Option<&str>,
) -> Result<(), Failure> {
    #[derive(Serialize)]
    struct Edited<'a> {
        path: &'a Path,
        key: String,
        /// As it reads back from the file; null for unset.
        value: Option<toml::Value>,
        /// Whether the file was rewritten.
        changed: bool,
        warnings: Vec<String>,
        /// Null unless --reload.
        reload: Option<Reloaded>,
    }
    #[derive(Serialize)]
    struct Reloaded {
        ok: bool,
        error: Option<String>,
    }
    let key = parse_key(key)?;
    let stamp = Stamp::of(path);
    let text = read(path)?;
    // Where the server reads requests now, before an edit can move it.
    let socket = if reload {
        Some(Config::control_socket(path).map_err(|e| crate::config_error(path, &e))?)
    } else {
        None
    };
    let (new, mut value) = match value {
        Some(value) => {
            let (new, landed) =
                keys::set(&text, &key, keys::parse_value(value)).map_err(|e| at(path, e))?;
            (Some(new), Some(landed))
        }
        None => (keys::unset(&text, &key).map_err(|e| at(path, e))?, None),
    };
    let mut warnings = Vec::new();
    let changed = new.as_ref().is_some_and(|new| *new != text);
    if let Some(new) = new.filter(|_| changed) {
        warnings = Config::check(&new, path).map(|c| c.warnings).map_err(|e| {
            at(
                path,
                format!("left as it is, the edit would make it invalid: {e}"),
            )
        })?;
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
    }
    if key.segments() == [Segment::Key("psk".to_owned())]
        && let Some(toml::Value::String(psk)) = &mut value
    {
        *psk = keys::mask_psk(psk);
    }
    let reload = socket.map(
        |socket| match control::request::<()>(&socket, &Request::Reload) {
            Ok(()) => Reloaded {
                ok: true,
                error: None,
            },
            Err(e) => Reloaded {
                ok: false,
                error: Some(e.to_string()),
            },
        },
    );
    let failed = reload.as_ref().is_some_and(|r| !r.ok);
    let edited = Edited {
        path,
        key: key.to_string(),
        value,
        changed,
        warnings,
        reload,
    };
    out.emit(&edited, |e| {
        let mut text = String::new();
        for warning in &e.warnings {
            let _ = writeln!(text, "warning: {warning}");
        }
        let _ = match (&e.value, e.changed) {
            (Some(value), true) => writeln!(text, "{} = {value}", e.key),
            (Some(value), false) => writeln!(text, "{} = {value} (unchanged)", e.key),
            (None, true) => writeln!(text, "removed {}", e.key),
            (None, false) => writeln!(text, "{} is not in the file", e.key),
        };
        let _ = match &e.reload {
            Some(Reloaded { error: None, .. }) => writeln!(text, "reloaded"),
            Some(Reloaded {
                error: Some(error), ..
            }) => writeln!(text, "reload failed: {error}"),
            None => Ok(()),
        };
        text
    })?;
    if failed {
        return Err(Failure::Reported);
    }
    Ok(())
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
            warnings: checked.warnings,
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
    out.emit(&diffed, |d| {
        let shown = |value: &Option<toml::Value>| {
            value
                .as_ref()
                .map_or_else(|| "(unset)".to_owned(), ToString::to_string)
        };
        let mut text = String::new();
        for c in &d.changes {
            let _ = writeln!(text, "{}: {} -> {}", c.key, shown(&c.from), shown(&c.to));
        }
        if d.changes.is_empty() {
            text.push_str("no changes\n");
        }
        for warning in &d.check.warnings {
            let _ = writeln!(text, "warning: {warning}");
        }
        if let Some(error) = &d.check.error {
            let _ = writeln!(text, "a reload would fail: {error}");
        }
        text
    })?;
    if !ok {
        return Err(Failure::Reported);
    }
    Ok(())
}

fn parse_key(key: &str) -> Result<KeyPath, Failure> {
    key.parse().map_err(Failure::Usage)
}

fn read(path: &Path) -> Result<String, Failure> {
    std::fs::read_to_string(path).map_err(|source| {
        crate::config_error(
            path,
            &ConfigError::Read {
                path: path.display().to_string(),
                source,
            },
        )
    })
}

fn at(path: &Path, e: impl std::fmt::Display) -> Failure {
    Failure::Failed(format!("{}: {e}", path.display()))
}
