//! The configuration as key paths (`tcp.idle_timeout`): the values in force
//! with defaults filled in, lookups, and the differences between two
//! configurations; edits of the text are in `document`. Only TOML is checked
//! here; `Config::check` validates.

mod document;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::Path,
    str::FromStr,
};

use serde::{Deserialize, Serialize};

use crate::{
    config::{LogLevel, Span, TomlError, from_toml},
    mask,
};

pub use self::document::{parse_value, render, set, unset};

/// Why a key path, a value or an edit was refused.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("key {0:?}: each part is a bare key, as in tcp.idle_timeout; an array is set whole")]
    Path(String),
    #[error(transparent)]
    Parse(#[from] TomlError),
    #[error("encoding values: {0}")]
    Encode(#[from] toml::ser::Error),
    /// The parser's message; the text itself stays out: it may be a PSK.
    #[error("not a TOML value ({0}); a string that starts with \" ' [ or {{ must be quoted")]
    Value(String),
    #[error("{0} is not set, and has no default")]
    Unset(KeyPath),
    #[error("{at} has no key {name:?}; it has {keys}")]
    Unknown {
        at: String,
        name: String,
        /// Those it has.
        keys: String,
    },
    #[error("{0} is a value: nothing is under it")]
    NotATable(String),
    #[error("the edit did not land ({0}); the file is left as it is")]
    NotLanded(Box<Error>),
}

/// `a.b.c`, each part a bare key (letters, digits, `_`, `-`). An array is one
/// value: no path leads into it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPath(String);

impl KeyPath {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The key within the table that holds it.
    fn name(&self) -> &str {
        self.0.rsplit_once('.').map_or(&self.0, |(_, name)| name)
    }

    /// The tables on the way to that one, outermost first: the name of each
    /// within the one before, and its own path.
    fn tables(&self) -> impl Iterator<Item = (&str, &str)> {
        let mut start = 0;
        self.0.match_indices('.').map(move |(dot, _)| {
            let name = &self.0[start..dot];
            start = dot + 1;
            (name, &self.0[..dot])
        })
    }
}

impl FromStr for KeyPath {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        let bare = |part: &str| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        };
        if s.split('.').all(bare) {
            Ok(Self(s.to_owned()))
        } else {
            Err(Error::Path(s.to_owned()))
        }
    }
}

impl fmt::Display for KeyPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Keys that have no default; a lookup says they are unset rather than
/// unknown.
const NO_DEFAULT: [&str; 5] = ["listen", "method", "psk", "psk_file", "control.socket"];

/// Whether `path` is one of [`NO_DEFAULT`] or a section with nothing else.
fn lacks_default(path: &str) -> bool {
    NO_DEFAULT.iter().any(|key| {
        key.strip_prefix(path)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    })
}

/// The values of a configuration: what the file sets, then every default it
/// leaves out.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Effective {
    pub config: toml::Table,
    /// Keys whose value is a default, sections the file leaves out
    /// included.
    pub defaults: Vec<String>,
    /// The PSK read from `psk_file`, masked; the text of a configuration
    /// does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_psk: Option<String>,
}

impl Effective {
    /// `level` in force instead of the configuration's `log.level`:
    /// neither it nor its section is a default any more.
    pub fn set_log_level(&mut self, level: LogLevel) {
        if let Some(toml::Value::Table(log)) = self.config.get_mut("log") {
            log.insert("level".to_owned(), level.name().into());
            self.defaults
                .retain(|key| key != "log" && key != "log.level");
        }
    }
}

/// The values of configuration text. Unless `reveal`, these are masked, as
/// each may be a PSK: `psk`, what is at a key the configuration does not have,
/// and whatever [may hold one](mask::may_hold_key), but for a `psk_file` there
/// is, a relative one in `base`.
///
/// # Errors
/// The text is not TOML.
pub fn effective(text: &str, base: &Path, reveal: bool) -> Result<Effective, Error> {
    let mut config: toml::Table = from_toml(text)?;
    let default = crate::config::defaults()?;
    if !reveal {
        config = masked(config, Some(&default), "", base);
    }
    let mut defaults = Vec::new();
    fill(&mut config, default, "", &mut defaults);
    Ok(Effective {
        config,
        defaults,
        file_psk: None,
    })
}

/// `table`, at `prefix`, with its PSK masked, wherever that was put.
fn masked(
    table: toml::Table,
    defaults: Option<&toml::Table>,
    prefix: &str,
    base: &Path,
) -> toml::Table {
    let entry = |(key, value): (String, toml::Value)| {
        let path = under(prefix, &key);
        let default = defaults.and_then(|table| table.get(&key));
        (mask::value(&key), masked_value(value, default, &path, base))
    };
    table.into_iter().map(entry).collect()
}

/// `value`, at `path`, with its PSK masked.
fn masked_value(
    value: toml::Value,
    default: Option<&toml::Value>,
    path: &str,
    base: &Path,
) -> toml::Value {
    match value {
        toml::Value::Table(inner) => {
            masked(inner, default.and_then(toml::Value::as_table), path, base).into()
        }
        toml::Value::String(file)
            if path == "psk_file" && mask::may_hold_key(&file) && mask::is_file(&file, base) =>
        {
            file.into()
        }
        value if path != "psk" && fits(&value, default, path) => masked_within(value),
        toml::Value::String(text) => mask::psk(&text).into(),
        other => mask::psk(&other.to_string()).into(),
    }
}

fn masked_within(value: toml::Value) -> toml::Value {
    match value {
        toml::Value::String(text) => mask::value(&text).into(),
        toml::Value::Array(items) => {
            toml::Value::Array(items.into_iter().map(masked_within).collect())
        }
        other => other,
    }
}

/// Whether `value`, not a table, is at a key of the configuration that takes
/// none, and holds none itself.
fn fits(value: &toml::Value, default: Option<&toml::Value>, path: &str) -> bool {
    let known = default.map_or(NO_DEFAULT.contains(&path), |default| !default.is_table());
    let nested = value
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item.is_table() || item.is_array()));
    known && !nested
}

/// The path of `key` in the table at `prefix`, empty for the top level. A key
/// that is not a bare one is quoted: a dot in it leads nowhere.
fn under(prefix: &str, key: &str) -> String {
    let key = toml_edit::Key::new(key);
    if prefix.is_empty() {
        key.to_string()
    } else {
        format!("{prefix}.{key}")
    }
}

fn fill(table: &mut toml::Table, defaults: toml::Table, prefix: &str, filled: &mut Vec<String>) {
    for (key, default) in defaults {
        let path = under(prefix, &key);
        let here = table.entry(key).or_insert_with(|| {
            filled.push(path.clone());
            if default.is_table() {
                toml::Value::Table(toml::Table::new())
            } else {
                default.clone()
            }
        });
        // A section the file sets to something other than a table is left to
        // validation to refuse.
        if let (toml::Value::Table(here), toml::Value::Table(default)) = (here, default) {
            fill(here, default, &path, filled);
        }
    }
}

/// The value at `key`.
///
/// # Errors
/// Nothing is there: the error names what is.
pub fn get<'a>(table: &'a toml::Table, key: &KeyPath) -> Result<&'a toml::Value, Error> {
    // `None` is a section without defaults that the file leaves out.
    let (mut table, mut at) = (Some(table), "");
    for (name, path) in key.tables() {
        table = match table.and_then(|table| table.get(name)) {
            Some(toml::Value::Table(inner)) => Some(inner),
            None if !lacks_default(path) => return Err(unknown(table, at, name)),
            None if !NO_DEFAULT.contains(&path) => None,
            _ => return Err(Error::NotATable(path.to_owned())),
        };
        at = path;
    }
    table
        .and_then(|table| table.get(key.name()))
        .ok_or_else(|| {
            if lacks_default(key.as_str()) {
                Error::Unset(key.clone())
            } else {
                unknown(table, at, key.name())
            }
        })
}

/// The table at `prefix` has no `name`; what it has includes the keys without
/// a default, set or not.
fn unknown(table: Option<&toml::Table>, prefix: &str, name: &str) -> Error {
    let without_default = NO_DEFAULT.iter().filter_map(|key| {
        let rest = if prefix.is_empty() {
            key
        } else {
            key.strip_prefix(prefix)?.strip_prefix('.')?
        };
        rest.split('.').next()
    });
    let keys: BTreeSet<&str> = table
        .into_iter()
        .flat_map(toml::Table::keys)
        .map(String::as_str)
        .chain(without_default)
        .collect();
    let keys: Vec<&str> = keys.into_iter().collect();
    Error::Unknown {
        at: if prefix.is_empty() {
            "the top level".to_owned()
        } else {
            prefix.to_owned()
        },
        // Part of an argument, which is masked only where it is repeated whole.
        name: mask::value(name),
        keys: if keys.is_empty() {
            "none".to_owned()
        } else {
            keys.join(", ")
        },
    }
}

/// One key whose value differs; `None` where a side does not have it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub key: String,
    pub from: Option<toml::Value>,
    pub to: Option<toml::Value>,
}

/// What differs from `from` to `to`, key by key: `psk` too when each read one
/// from its `psk_file`. Arrays are compared whole; an empty table is as good as
/// none, and a duration is the same however it is written.
#[must_use]
pub fn diff(from: &Effective, to: &Effective) -> Vec<Change> {
    let (mut old, mut new) = (BTreeMap::new(), BTreeMap::new());
    leaves(&from.config, "", &mut old);
    leaves(&to.config, "", &mut new);
    if let (Some(from), Some(to)) = (&from.file_psk, &to.file_psk) {
        old.insert("psk".to_owned(), from.as_str().into());
        new.insert("psk".to_owned(), to.as_str().into());
    }
    let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    keys.into_iter()
        .filter(|&key| !same(old.get(key), new.get(key)))
        .map(|key| Change {
            key: key.clone(),
            from: old.get(key).cloned(),
            to: new.get(key).cloned(),
        })
        .collect()
}

fn same(a: Option<&toml::Value>, b: Option<&toml::Value>) -> bool {
    let span = |value: Option<&toml::Value>| value?.as_str()?.parse::<Span>().ok();
    a == b || span(a).is_some_and(|a| Some(a) == span(b))
}

/// Every value under `table`, at `prefix`, that is not a table, by its path.
fn leaves(table: &toml::Table, prefix: &str, out: &mut BTreeMap<String, toml::Value>) {
    for (key, value) in table {
        let path = under(prefix, key);
        if let toml::Value::Table(inner) = value {
            leaves(inner, &path, out);
        } else {
            out.insert(path, value.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(text: &str) -> KeyPath {
        text.parse().unwrap()
    }

    fn table(text: &str) -> toml::Table {
        text.parse().unwrap()
    }

    #[test]
    fn key_paths_parse_and_print() {
        for text in ["psk", "tcp.idle_timeout", "a.b-c_d.e"] {
            assert_eq!(key(text).to_string(), text);
        }
        let path = key("a.b.c");
        assert_eq!(Vec::from_iter(path.tables()), [("a", "a"), ("b", "a.b")]);
        assert_eq!(path.name(), "c");
        for bad in ["", ".", "a..b", "a.", ".a", "a[0]", "a b", "a.\"b\""] {
            assert!(bad.parse::<KeyPath>().is_err(), "{bad:?}");
        }
    }

    const MINIMAL: &str = "listen = [\"[::]:8388\"]\nmethod = \"2022-blake3-aes-128-gcm\"\n\
                           psk = \"AAAAAAAAAAAAAAAAAAAAAA==\"\n[tcp]\nidle_timeout = \"5m\"\n";

    #[test]
    fn effective_fills_defaults_and_masks_the_psk() {
        let values = effective(MINIMAL, Path::new("."), false).unwrap();
        assert_eq!(
            values.config["psk"].as_str(),
            Some(mask::psk("AAAAAAAAAAAAAAAAAAAAAA==").as_str())
        );
        assert_eq!(
            get(&values.config, &key("tcp.idle_timeout"))
                .unwrap()
                .as_str(),
            Some("5m")
        );
        assert_eq!(
            get(&values.config, &key("tcp.connect_timeout"))
                .unwrap()
                .as_str(),
            Some("5s")
        );
        assert!(values.defaults.contains(&"tcp.connect_timeout".to_owned()));
        assert!(
            values
                .defaults
                .contains(&"outbound.block_private".to_owned())
        );
        assert!(!values.defaults.contains(&"tcp.idle_timeout".to_owned()));
        assert!(!values.defaults.iter().any(|k| k == "tcp" || k == "listen"));
        // A section the file leaves out is a default as a whole.
        assert!(values.defaults.contains(&"dns".to_owned()));
        // A value put in force over it: neither it nor its section is.
        let mut overlaid = values.clone();
        overlaid.set_log_level(LogLevel::Warn);
        assert_eq!(overlaid.config["log"]["level"].as_str(), Some("warn"));
        assert_eq!(
            Vec::from_iter(values.defaults.iter().filter(|k| k.starts_with("log"))),
            ["log", "log.access", "log.format", "log.level"]
        );
        assert_eq!(
            Vec::from_iter(overlaid.defaults.iter().filter(|k| k.starts_with("log"))),
            ["log.access", "log.format"]
        );
        assert_eq!(overlaid.defaults.len(), values.defaults.len() - 2);
        let revealed = effective(MINIMAL, Path::new("."), true).unwrap();
        assert_eq!(
            revealed.config["psk"].as_str(),
            Some("AAAAAAAAAAAAAAAAAAAAAA==")
        );
        // Sections set to something else are left for validation to refuse.
        let odd = effective("tcp = 1\n", Path::new("."), true).unwrap();
        assert_eq!(odd.config["tcp"].as_integer(), Some(1));
        assert!(effective("a = ", Path::new("."), false).is_err());
    }

    /// The defaults and `NO_DEFAULT` say what a key is, so together they name
    /// every key there is.
    #[test]
    fn every_key_has_a_default_or_is_listed_as_having_none() {
        // An unknown key is refused with the names of the known ones.
        let known = |section: &str| {
            let e = crate::config::Config::parse(
                &format!("{section}\nunknown = 1\n"),
                std::path::Path::new("."),
            )
            .unwrap_err()
            .to_string();
            let names = e.split('`').skip(1).step_by(2).map(str::to_owned);
            let mut names = Vec::from_iter(names);
            assert_eq!(names.remove(0), "unknown", "{e}");
            names.sort();
            names
        };
        let mut without = Vec::new();
        let defaults = crate::config::defaults().unwrap();
        for name in known("") {
            let within = || known(&format!("[{name}]"));
            if let Some(section) = defaults.get(&name) {
                let section = section.as_table().unwrap();
                assert_eq!(within(), Vec::from_iter(section.keys().cloned()), "{name}");
            } else if name == "control" {
                without.extend(within().iter().map(|key| under(&name, key)));
            } else {
                without.push(name);
            }
        }
        without.sort();
        let mut listed = NO_DEFAULT;
        listed.sort_unstable();
        assert_eq!(without, listed);
    }

    #[test]
    fn effective_masks_a_misplaced_psk() {
        // Misspelled, in the wrong section or not a string, it stays hidden.
        for (text, path) in [
            ("psk = [\"SECRET\"]\n", "psk"),
            ("psk = { a = \"SECRET\" }\n", "psk.a"),
            ("pks = \"SECRET\"\n", "pks"),
            ("[control]\npsk = \"SECRET\"\n", "control.psk"),
            ("[tcp]\npsk = \"SECRET\"\n", "tcp.psk"),
            ("[[more]]\npsk = \"SECRET\"\n", "more"),
            ("[[tcp]]\npsk = \"SECRET\"\n", "tcp"),
            ("tcp = \"SECRET\"\n", "tcp"),
            ("[[listen]]\npsk = \"SECRET\"\n", "listen"),
            ("listen = [[\"SECRET\"]]\n", "listen"),
        ] {
            let shown = effective(text, Path::new("."), false).unwrap().config;
            let value = get(&shown, &key(path)).unwrap().as_str().unwrap();
            assert!(value.starts_with("<hidden sha256:"), "{shown}");
            assert!(!shown.to_string().contains("SECRET"), "{shown}");
        }
        // Well-formed, it stays hidden at a key that takes something else too.
        let psk = "AAAAAAAAAAAAAAAAAAAAAA==";
        for text in [
            format!("listen = \"{psk}\"\n"),
            format!("listen = [\"{psk}\"]\n"),
            format!("method = \"{psk}\"\n"),
            format!("psk_file = \"{psk}\"\n"),
            format!("tcp.fast_open = \"{psk}\"\n"),
            format!("\"control.socket\" = \"{psk}\"\n"),
            format!("\"{psk}\" = 1\n"),
        ] {
            let shown = effective(&text, Path::new("."), false)
                .unwrap()
                .config
                .to_string();
            assert!(shown.contains(&mask::psk(psk)), "{shown}");
            assert!(!shown.contains(psk), "{shown}");
        }
        let plain = "psk_file = \"/k\"\n[control]\nsocket = \"/s\"\n[dns]\nservers = [\"::1\"]\n";
        let shown = effective(plain, Path::new("."), false).unwrap().config;
        assert_eq!(shown["psk_file"].as_str(), Some("/k"));
        assert_eq!(shown["control"]["socket"].as_str(), Some("/s"));
        assert!(shown["dns"]["servers"].is_array());
    }

    #[test]
    fn lookups_say_what_is_there_instead() {
        let values = effective(
            &format!("{MINIMAL}[dns]\nservers = [\"192.0.2.1\"]\n"),
            Path::new("."),
            false,
        )
        .unwrap()
        .config;
        let err = |text: &str| get(&values, &key(text)).unwrap_err().to_string();
        assert!(err("tcp.nope").starts_with("tcp has no key \"nope\"; it has connect_timeout,"));
        for unknown in ["nope", "nope.x"] {
            let error = err(unknown);
            assert!(error.starts_with("the top level has no key \"nope\"; it has control,"));
        }
        assert_eq!(
            err("control.socket"),
            "control.socket is not set, and has no default"
        );
        assert_eq!(err("psk_file"), "psk_file is not set, and has no default");
        assert_eq!(err("control"), "control is not set, and has no default");
        assert!(err("cont").starts_with("the top level has no key"));
        assert_eq!(
            err("control.sock"),
            "control has no key \"sock\"; it has socket"
        );
        for value in ["control.socket.x", "tcp.idle_timeout.x"] {
            assert!(err(value).ends_with("is a value: nothing is under it"));
        }
        assert_eq!(err("method.x"), "method is a value: nothing is under it");
        assert_eq!(
            err("dns.servers.x"),
            "dns.servers is a value: nothing is under it"
        );
    }

    #[test]
    fn diff_goes_key_by_key() {
        let values = |text: &str| Effective {
            config: table(text),
            defaults: Vec::new(),
            file_psk: None,
        };
        let from = values("a = 1\nlist = [1, 2]\n[t]\nb = \"x\"\n");
        let to = values("a = 1\nlist = [1, 3]\n[t]\nb = \"y\"\nnew = true\n");
        let changes: Vec<(String, Option<String>, Option<String>)> = diff(&from, &to)
            .into_iter()
            .map(|c| {
                (
                    c.key,
                    c.from.map(|v| v.to_string()),
                    c.to.map(|v| v.to_string()),
                )
            })
            .collect();
        let some = |s: &str| Some(s.to_owned());
        assert_eq!(
            changes,
            [
                ("list".into(), some("[1, 2]"), some("[1, 3]")),
                ("t.b".into(), some("\"x\""), some("\"y\"")),
                ("t.new".into(), None, some("true")),
            ]
        );
        assert_eq!(diff(&from, &from), []);
        let keys = |changes: Vec<Change>| changes.into_iter().map(|c| c.key).collect::<Vec<_>>();
        // An array is one value, empty or not.
        assert_eq!(keys(diff(&values("a = []\n"), &values("a = [1]\n"))), ["a"]);
        // A dot within a key is not a step into a table.
        let dotted = "\"t.a\" = 2\n[t]\na = 1\n";
        assert_eq!(
            keys(diff(&values("[t]\na = 1\n"), &values(dotted))),
            ["\"t.a\""]
        );
        // An empty table sets nothing.
        assert_eq!(diff(&values("[t]\n"), &values("")), []);
        assert_eq!(
            keys(diff(&values("[t]\n"), &values("[t]\na = 1\n"))),
            ["t.a"]
        );
        assert_eq!(
            keys(diff(&values("t = 1\n"), &values("[t]\na = 1\n"))),
            ["t", "t.a"]
        );
        // A duration written another way.
        let (minutes, seconds) = (values("t = \"5m\"\n"), values("t = \"300s\"\n"));
        assert_eq!(diff(&minutes, &seconds), []);
        assert_eq!(keys(diff(&minutes, &values("t = \"301s\"\n"))), ["t"]);
        assert_eq!(keys(diff(&minutes, &values("t = \"x\"\n"))), ["t"]);
        assert_eq!(
            keys(diff(&values("t = \"y\"\n"), &values("t = \"x\"\n"))),
            ["t"]
        );
        // The key in `psk_file`, where both have one.
        let holding = |psk: &str| Effective {
            file_psk: Some(psk.to_owned()),
            ..values("psk_file = \"psk\"\n")
        };
        assert_eq!(diff(&holding("a"), &holding("a")), []);
        assert_eq!(keys(diff(&holding("a"), &holding("b"))), ["psk"]);
        assert_eq!(diff(&holding("a"), &values("psk_file = \"psk\"\n")), []);
    }
}
