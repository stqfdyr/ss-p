//! The configuration as key paths (`tcp.idle_timeout`): the values in force
//! with defaults filled in, lookups, edits that keep the file's comments and
//! layout, and the differences between two configurations. Only TOML is
//! checked here; `Config::check` validates.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use toml_edit::{DocumentMut, InlineTable, Item, Table, TableLike, Value};

use crate::{
    config::{LogLevel, TomlError, from_toml},
    mask,
};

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

/// The values of a configuration: what the file sets, then every default it
/// leaves out.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Effective {
    pub config: toml::Table,
    /// Keys whose value is a default, sections the file leaves out
    /// included.
    pub defaults: Vec<String>,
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
/// and whatever would do as one.
///
/// # Errors
/// The text is not TOML.
pub fn effective(text: &str, reveal: bool) -> Result<Effective, Error> {
    let mut config: toml::Table = from_toml(text)?;
    let default = crate::config::defaults()?;
    if !reveal {
        config = masked(config, Some(&default), "");
    }
    let mut defaults = Vec::new();
    fill(&mut config, default, "", &mut defaults);
    Ok(Effective { config, defaults })
}

/// `table`, at `prefix`, with its PSK masked, wherever that was put.
fn masked(table: toml::Table, defaults: Option<&toml::Table>, prefix: &str) -> toml::Table {
    let entry = |(key, value): (String, toml::Value)| {
        let path = under(prefix, &key);
        let default = defaults.and_then(|table| table.get(&key));
        let value = match value {
            toml::Value::Table(inner) => {
                masked(inner, default.and_then(toml::Value::as_table), &path).into()
            }
            value if path != "psk" && fits(&value, default, &path) => masked_within(value),
            toml::Value::String(text) => mask::psk(&text).into(),
            other => mask::psk(&other.to_string()).into(),
        };
        (mask::within(&key), value)
    };
    table.into_iter().map(entry).collect()
}

fn masked_within(value: toml::Value) -> toml::Value {
    match value {
        toml::Value::String(text) => mask::within(&text).into(),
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

/// The path of `key` in the table at `prefix`, empty for the top level.
fn under(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_owned()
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
    let (mut table, mut at) = (table, "the top level");
    for (name, path) in key.tables() {
        table = child(table, name, at, key)?
            .as_table()
            .ok_or_else(|| Error::NotATable(path.to_owned()))?;
        at = path;
    }
    child(table, key.name(), at, key)
}

/// `name` in the table at `at`, on the way to `key`.
fn child<'a>(
    table: &'a toml::Table,
    name: &str,
    at: &str,
    key: &KeyPath,
) -> Result<&'a toml::Value, Error> {
    table.get(name).ok_or_else(|| {
        if NO_DEFAULT.contains(&key.as_str()) {
            return Error::Unset(key.clone());
        }
        let keys: Vec<&str> = table.keys().map(String::as_str).collect();
        let keys = if keys.is_empty() {
            "none".to_owned()
        } else {
            keys.join(", ")
        };
        Error::Unknown {
            at: at.to_owned(),
            name: name.to_owned(),
            keys,
        }
    })
}

/// One key whose value differs; `None` where a side does not have it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub key: String,
    pub from: Option<toml::Value>,
    pub to: Option<toml::Value>,
}

/// What differs from `from` to `to`, key by key, in the order of
/// `from` and then of what only `to` has. Arrays are compared whole.
#[must_use]
pub fn diff(from: &toml::Table, to: &toml::Table) -> Vec<Change> {
    let (mut old, mut new) = (Vec::new(), Vec::new());
    leaves(from, "", &mut old);
    leaves(to, "", &mut new);
    let find = |side: &[(String, &toml::Value)], key: &str| {
        side.iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| (*v).clone())
    };
    let mut changes: Vec<Change> = old
        .iter()
        .filter_map(|(key, value)| {
            let to = find(&new, key);
            (to.as_ref() != Some(*value)).then(|| Change {
                key: key.clone(),
                from: Some((*value).clone()),
                to,
            })
        })
        .collect();
    changes.extend(
        new.iter()
            .filter(|(key, _)| find(&old, key).is_none())
            .map(|(key, value)| Change {
                key: key.clone(),
                from: None,
                to: Some((*value).clone()),
            }),
    );
    // An empty table against what is under it on the other side: those
    // keys tell it.
    let under = |side: &[(String, &toml::Value)], key: &str| {
        side.iter().any(|(k, _)| {
            k.strip_prefix(key)
                .is_some_and(|rest| rest.starts_with('.'))
        })
    };
    let hollow = |value: &toml::Value| matches!(value, toml::Value::Table(t) if t.is_empty());
    changes.retain(|c| match (&c.from, &c.to) {
        (Some(value), None) if hollow(value) => !under(&new, &c.key),
        (None, Some(value)) if hollow(value) => !under(&old, &c.key),
        _ => true,
    });
    changes
}

/// The leaves under a value; an empty table is a leaf itself, so that it
/// still shows.
fn branch<'a>(value: &'a toml::Value, path: String, out: &mut Vec<(String, &'a toml::Value)>) {
    match value {
        toml::Value::Table(t) if !t.is_empty() => leaves(t, &path, out),
        _ => out.push((path, value)),
    }
}

fn leaves<'a>(table: &'a toml::Table, prefix: &str, out: &mut Vec<(String, &'a toml::Value)>) {
    for (key, value) in table {
        branch(value, under(prefix, key), out);
    }
}

/// Configuration text: the values, defaults marked `# default`.
///
/// # Errors
/// The values do not make TOML; a bug.
pub fn render(effective: &Effective) -> Result<String, Error> {
    let mut doc = document(&toml::to_string(&effective.config)?)?;
    for key in &effective.defaults {
        if let Ok(key) = key.parse::<KeyPath>()
            && let Ok(Some(holder)) = find(doc.as_table_mut(), &key)
            && let Some(Item::Value(value)) = holder.table.get_mut(key.name())
        {
            value.decor_mut().set_suffix(" # default");
        }
    }
    Ok(doc.to_string())
}

/// A value given on the command line, trimmed: TOML when it reads as a
/// value, else the text as a string. A date is a string too: no key takes a
/// date. Text that starts like a TOML string, array or table must be one,
/// so that a stray quote or comment does not end up in a string; a
/// bracketed IPv6 address (`[::]:8388`) is the exception.
///
/// # Errors
/// The text starts as TOML does and is not TOML.
pub fn parse_value(text: &str) -> Result<Value, Error> {
    let text = text.trim();
    match text.parse::<Value>() {
        Ok(Value::Datetime(_)) => Ok(Value::from(text)),
        Ok(mut value) => {
            value.decor_mut().clear();
            Ok(value)
        }
        Err(e) if text.starts_with(['"', '\'', '[', '{']) && !bracketed_address(text) => {
            Err(Error::Value(e.message().trim_end().to_owned()))
        }
        Err(_) => Ok(Value::from(text)),
    }
}

/// `[::1]:53` or `[::1]`.
fn bracketed_address(text: &str) -> bool {
    text.parse::<std::net::SocketAddr>().is_ok()
        || text
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .is_some_and(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok())
}

/// How a table is written. A multi-line inline table (TOML 1.1) is edited
/// without relaying it out: its comments sit in the decor that would be
/// reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// `[name]`, or the document itself.
    Section,
    /// `{ ... }` on one line.
    Line,
    /// `{ ... }` over several lines.
    Lines,
}

/// A table in a document.
struct Holder<'a> {
    table: &'a mut dyn TableLike,
    form: Form,
}

impl<'a> Holder<'a> {
    /// The document itself.
    fn top(table: &'a mut Table) -> Self {
        Self {
            table,
            form: Form::Section,
        }
    }

    /// The table `item`, at `path`; an error if it is something else.
    fn new(item: &'a mut Item, path: &str) -> Result<Self, Error> {
        match item {
            Item::Table(table) => Ok(Self::top(table)),
            Item::Value(Value::InlineTable(table)) => {
                let form = if table.to_string().contains('\n') {
                    Form::Lines
                } else {
                    Form::Line
                };
                Ok(Self { table, form })
            }
            _ => Err(Error::NotATable(path.to_owned())),
        }
    }

    /// An empty table to go in this one, written the same way.
    fn empty_table(&self) -> Item {
        if self.form == Form::Section {
            let mut table = Table::new();
            table.set_implicit(true);
            Item::Table(table)
        } else {
            Item::Value(Value::InlineTable(InlineTable::new()))
        }
    }
}

/// The table that holds `key`; `None` when the document lacks it.
fn find<'a>(root: &'a mut Table, key: &KeyPath) -> Result<Option<Holder<'a>>, Error> {
    let mut holder = Holder::top(root);
    for (name, path) in key.tables() {
        let Some(item) = holder.table.get_mut(name) else {
            return Ok(None);
        };
        holder = Holder::new(item, path)?;
    }
    Ok(Some(holder))
}

/// The table that holds `key`, made with those on the way to it where missing.
fn find_or_make<'a>(root: &'a mut Table, key: &KeyPath) -> Result<Holder<'a>, Error> {
    let mut holder = Holder::top(root);
    for (name, path) in key.tables() {
        let empty = holder.empty_table();
        holder = Holder::new(holder.table.entry(name).or_insert(empty), path)?;
    }
    Ok(holder)
}

fn document(text: &str) -> Result<DocumentMut, Error> {
    text.parse()
        .map_err(|e: toml_edit::TomlError| TomlError::new(text, e.span(), e.message()).into())
}

/// `text` with `key` set to `value`, and the value as it reads back, masked
/// as by [`effective`]. Comments and layout are kept, the comment trailing a
/// replaced value included; those inside it go with it. Missing tables are
/// made. A table given inline is written as a section where the file has
/// sections.
///
/// # Errors
/// The text is not TOML, or the path runs through a value.
pub fn set(text: &str, key: &KeyPath, value: Value) -> Result<(String, toml::Value), Error> {
    let mut doc = document(text)?;
    let Holder { table, form } = find_or_make(doc.as_table_mut(), key)?;
    if let Some(old) = table.get_mut(key.name()) {
        replace(old, value);
    } else {
        table.insert(key.name(), fresh(value, form));
        if form == Form::Line {
            // One line holds no comments: laid out afresh, the space before
            // `}` stays at the end.
            table.fmt();
        }
    }
    let text = doc.to_string();
    // The edit must read back where it was meant to land.
    let table = masked(from_toml(&text)?, Some(&crate::config::defaults()?), "");
    let landed = get(&table, key)
        .map_err(|e| Error::NotLanded(Box::new(e)))?
        .clone();
    Ok((text, landed))
}

/// `value` in place of `old`, in `old`'s form: sections stay sections.
fn replace(old: &mut Item, value: Value) {
    match old {
        Item::Value(v) => {
            let decor = v.decor().clone();
            *v = value;
            *v.decor_mut() = decor;
        }
        Item::Table(t) => {
            let decor = t.decor().clone();
            *old = fresh(value, Form::Section);
            if let Item::Table(t) = old {
                *t.decor_mut() = decor;
            }
        }
        Item::ArrayOfTables(_) | Item::None => *old = fresh(value, Form::Section),
    }
}

/// An item for `value` in a table of `form`: an inline table given to a section
/// becomes a section.
fn fresh(value: Value, form: Form) -> Item {
    match value {
        Value::InlineTable(t) if form == Form::Section => {
            let mut table = t.into_table();
            table.fmt();
            Item::Table(table)
        }
        value => Item::Value(value),
    }
}

/// `text` without `key`; `None` when it does not set the key. Comments
/// above the key go with it.
///
/// # Errors
/// The text is not TOML, or the path runs through a value.
pub fn unset(text: &str, key: &KeyPath) -> Result<Option<String>, Error> {
    let mut doc = document(text)?;
    let Some(Holder { table, form }) = find(doc.as_table_mut(), key)? else {
        return Ok(None);
    };
    if table.remove(key.name()).is_none() {
        return Ok(None);
    }
    if form == Form::Line {
        table.fmt();
    }
    Ok(Some(doc.to_string()))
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
        let values = effective(MINIMAL, false).unwrap();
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
        let revealed = effective(MINIMAL, true).unwrap();
        assert_eq!(
            revealed.config["psk"].as_str(),
            Some("AAAAAAAAAAAAAAAAAAAAAA==")
        );
        // Sections set to something else are left for validation to refuse.
        let odd = effective("tcp = 1\n", true).unwrap();
        assert_eq!(odd.config["tcp"].as_integer(), Some(1));
        assert!(effective("a = ", false).is_err());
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
            let shown = effective(text, false).unwrap().config;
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
            let shown = effective(&text, false).unwrap().config.to_string();
            assert!(shown.contains(&mask::psk(psk)), "{shown}");
            assert!(!shown.contains(psk), "{shown}");
        }
        let plain = "psk_file = \"/k\"\n[control]\nsocket = \"/s\"\n[dns]\nservers = [\"::1\"]\n";
        let shown = effective(plain, false).unwrap().config;
        assert_eq!(shown["psk_file"].as_str(), Some("/k"));
        assert_eq!(shown["control"]["socket"].as_str(), Some("/s"));
        assert!(shown["dns"]["servers"].is_array());
    }

    #[test]
    fn lookups_say_what_is_there_instead() {
        let values = effective(
            &format!("{MINIMAL}[dns]\nservers = [\"192.0.2.1\"]\n"),
            false,
        )
        .unwrap()
        .config;
        let err = |text: &str| get(&values, &key(text)).unwrap_err().to_string();
        assert!(err("tcp.nope").starts_with("tcp has no key \"nope\"; it has connect_timeout,"));
        assert!(err("nope").starts_with("the top level has no key"));
        assert_eq!(
            err("control.socket"),
            "control.socket is not set, and has no default"
        );
        assert_eq!(err("psk_file"), "psk_file is not set, and has no default");
        assert_eq!(err("method.x"), "method is a value: nothing is under it");
        assert_eq!(
            err("dns.servers.x"),
            "dns.servers is a value: nothing is under it"
        );
    }

    #[test]
    fn parse_value_takes_toml_or_else_a_string() {
        let value = |text: &str| parse_value(text).unwrap().to_string();
        assert_eq!(value("5"), "5");
        assert_eq!(value("-1"), "-1");
        assert_eq!(value("true"), "true");
        assert_eq!(value("10s"), "\"10s\"");
        assert_eq!(value("\"x\""), "\"x\"");
        assert_eq!(value("debug"), "\"debug\"");
        assert_eq!(value("1.1.1.1"), "\"1.1.1.1\"");
        assert_eq!(
            value("2022-blake3-aes-128-gcm"),
            "\"2022-blake3-aes-128-gcm\""
        );
        assert_eq!(value("2024-01-01"), "\"2024-01-01\"", "no key takes a date");
        assert_eq!(value(""), "\"\"");
        assert_eq!(value(" debug "), "\"debug\"", "trimmed as values are");
        assert_eq!(value(" [ 1, 2 ] "), "[ 1, 2 ]");
        assert!(parse_value("{ a = 1 }").unwrap().is_inline_table());
        assert_eq!(value("[::]:8388"), "\"[::]:8388\"");
        assert_eq!(value("[::1]"), "\"[::1]\"");
        let err = |text: &str| parse_value(text).unwrap_err().to_string();
        assert!(!err("\"secret").contains("secret"));
        // What starts as TOML must be TOML: no quotes or comments in strings.
        for bad in ["\"5m\" # moved", "\"x", "'x", "[1,", "{ a = }", "[::1"] {
            assert!(err(bad).starts_with("not a TOML value ("), "{bad}");
        }
    }

    #[test]
    fn set_keeps_comments_and_the_layout() {
        let text = "# top\nmethod = \"m\"\nlisten = [\"[::]:8388\"]\n\n[tcp] # timeouts\n# idle\nidle_timeout = \"5m\" # clients\n";
        let set_ = |text: &str, k: &str, v: &str| set(text, &key(k), parse_value(v).unwrap());
        // A replaced value keeps its comments.
        let (out, landed) = set_(text, "tcp.idle_timeout", "10m").unwrap();
        assert_eq!(out, text.replace("\"5m\"", "\"10m\""));
        assert_eq!(landed.as_str(), Some("10m"));
        let (out, landed) = set_("", "pks", "SECRET").unwrap();
        assert_eq!(out, "pks = \"SECRET\"\n");
        assert_eq!(landed.as_str(), Some(mask::psk("SECRET").as_str()));
        // A new key goes into its table; a new table at the end.
        let (out, _) = set_(text, "tcp.keepalive", "0").unwrap();
        assert!(
            out.contains("idle_timeout = \"5m\" # clients\nkeepalive = 0\n"),
            "{out}"
        );
        let (out, _) = set_(text, "log.level", "debug").unwrap();
        assert!(
            out.ends_with("# clients\n\n[log]\nlevel = \"debug\"\n"),
            "{out}"
        );
        // An array is set whole.
        let (out, landed) = set_(text, "listen", "[\"[::]:1\", \"[::]:2\"]").unwrap();
        assert!(out.contains("listen = [\"[::]:1\", \"[::]:2\"]\n"), "{out}");
        assert_eq!(landed.as_array().map(Vec::len), Some(2));
        // Within an inline table, one given inline is written as given.
        let (out, _) = set_("tcp = { a = 1 }\n", "tcp.b", "{x=1}").unwrap();
        assert_eq!(out, "tcp = { a = 1, b = {x=1} }\n");
        // A section given whole stays a section; created ones too.
        let (out, _) = set_(text, "dns", "{ servers = [\"1.1.1.1\"] }").unwrap();
        assert!(out.ends_with("\n[dns]\nservers = [\"1.1.1.1\"]\n"), "{out}");
        let (out, _) = set_(text, "tcp", "{ idle_timeout = \"1m\" }").unwrap();
        assert!(
            out.contains("[tcp] # timeouts\nidle_timeout = \"1m\"\n"),
            "{out}"
        );
        // Dotted keys and inline tables keep their form.
        let (out, _) = set_("tcp.idle_timeout = \"5m\"\n", "tcp.keepalive", "\"9s\"").unwrap();
        assert_eq!(out, "tcp.idle_timeout = \"5m\"\ntcp.keepalive = \"9s\"\n");
        let (out, _) = set_(
            "tcp = { idle_timeout = \"5m\" }\n",
            "tcp.keepalive",
            "\"9s\"",
        )
        .unwrap();
        assert_eq!(out, "tcp = { idle_timeout = \"5m\", keepalive = \"9s\" }\n");
        // Nothing goes under a value.
        assert_eq!(
            set_(text, "listen.x", "1").unwrap_err().to_string(),
            "listen is a value: nothing is under it"
        );
        assert!(set_("a = ", "a", "1").is_err());
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "a list of cases")]
    fn unset_removes_keys() {
        let text = "listen = [\"a\", \"b\"]\n[tcp]\n# idle\nidle_timeout = \"5m\"\nkeepalive = 0\n\
                    [dns]\nservers = [\"x\", \"y\"]\n";
        let unset_ = |k: &str| unset(text, &key(k));
        assert_eq!(
            unset_("tcp.idle_timeout").unwrap().unwrap(),
            text.replace("# idle\nidle_timeout = \"5m\"\n", "")
        );
        assert_eq!(
            unset_("dns.servers").unwrap().unwrap(),
            text.replace("servers = [\"x\", \"y\"]\n", "")
        );
        assert_eq!(
            unset_("tcp").unwrap().unwrap(),
            "listen = [\"a\", \"b\"]\n[dns]\nservers = [\"x\", \"y\"]\n"
        );
        // No setting is an array of tables: one left in a file goes whole.
        let tables = "[[a.b]]\nc = 1\n";
        assert!(unset(tables, &key("a.b.c")).is_err());
        assert_eq!(unset(tables, &key("a.b")).unwrap().unwrap(), "");
        for absent in ["tcp.fast_open", "log.level", "log"] {
            assert_eq!(unset_(absent).unwrap(), None, "{absent}");
        }
        assert_eq!(
            unset(
                "tcp = { idle_timeout = \"5m\", keepalive = 0 }\n",
                &key("tcp.keepalive")
            )
            .unwrap()
            .unwrap(),
            "tcp = { idle_timeout = \"5m\" }\n"
        );
        // A multi-line inline table keeps its other comments; the one after
        // the comma before the removed pair goes with it.
        let multi = "tcp = { # timeouts\n  idle_timeout = \"5m\", # clients\n  keepalive = 0,\n}\n";
        assert_eq!(
            unset(multi, &key("tcp.keepalive")).unwrap().unwrap(),
            "tcp = { # timeouts\n  idle_timeout = \"5m\",\n}\n"
        );
        let (out, _) = set(multi, &key("tcp.fast_open"), parse_value("5").unwrap()).unwrap();
        assert_eq!(
            out,
            "tcp = { # timeouts\n  idle_timeout = \"5m\", # clients\n  keepalive = 0, fast_open = 5 ,\n}\n"
        );
        // A comment stays with its own pair.
        let (out, _) = set(
            "tcp = {\n  a = 1 # one\n}\n",
            &key("tcp.b"),
            parse_value("2").unwrap(),
        )
        .unwrap();
        assert_eq!(out, "tcp = {\n  a = 1 # one\n, b = 2 }\n");
        assert_eq!(
            unset("tcp = {\n  a = 1,\n  z = 2 # two\n}\n", &key("tcp.z"))
                .unwrap()
                .unwrap(),
            "tcp = {\n  a = 1}\n"
        );
        // One line is laid out afresh. The space toml_edit keeps in a dotted
        // key's table or an empty table stays: odd, but the values are
        // right.
        let one = |text: &str, k: &str, v: Option<&str>| match v {
            Some(v) => set(text, &key(k), parse_value(v).unwrap()).unwrap().0,
            None => unset(text, &key(k)).unwrap().unwrap(),
        };
        assert_eq!(
            one("tcp = { x.y = 1 }\n", "tcp.z", Some("2")),
            "tcp = { x.y = 1 , z = 2 }\n"
        );
        assert_eq!(one("tcp = { }\n", "tcp.z", Some("2")), "tcp = { z = 2  }\n");
        assert_eq!(
            one("tcp = { x.y = 1, z = 2 }\n", "tcp.z", None),
            "tcp = { x.y = 1}\n"
        );
        assert_eq!(
            one("tcp = { a = 1, b.c = 2 } # kept\n", "tcp.b", None),
            "tcp = { a = 1 } # kept\n"
        );
        // A section keeps the layout of what is left.
        assert_eq!(
            unset(
                "[tcp]\nidle_timeout=\"5m\"\nkeepalive = 0 # gone with it\n",
                &key("tcp.keepalive")
            )
            .unwrap()
            .unwrap(),
            "[tcp]\nidle_timeout=\"5m\"\n"
        );
        assert!(unset_("listen.x").is_err());
        assert!(unset_("dns.servers.x").is_err());
    }

    #[test]
    fn diff_goes_key_by_key() {
        let from = table("a = 1\nlist = [1, 2]\n[t]\nb = \"x\"\n");
        let to = table("a = 1\nlist = [1, 3]\n[t]\nb = \"y\"\nnew = true\n");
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
        assert_eq!(keys(diff(&table("a = []\n"), &table("a = [1]\n"))), ["a"]);
        // An empty table still shows, and gives way to the keys under it.
        assert_eq!(keys(diff(&table("[t]\n"), &table(""))), ["t"]);
        assert_eq!(keys(diff(&table("[t]\n"), &table("[t]\na = 1\n"))), ["t.a"]);
        assert_eq!(
            keys(diff(&table("t = 1\n"), &table("[t]\na = 1\n"))),
            ["t", "t.a"]
        );
    }

    #[test]
    fn render_marks_defaults() {
        let text = render(&effective(MINIMAL, false).unwrap()).unwrap();
        assert!(
            text.contains("\n[tcp]\nconnect_timeout = \"5s\" # default\n"),
            "{text}"
        );
        assert!(text.contains("\nidle_timeout = \"5m\"\n"), "{text}");
        assert!(
            text.contains("\n[outbound]\nblock_private = true # default\n"),
            "{text}"
        );
        // What it prints reads back as the same values.
        let again: toml::Table = text.parse().unwrap();
        assert_eq!(again, effective(MINIMAL, false).unwrap().config);
    }
}
