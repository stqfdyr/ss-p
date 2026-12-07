//! The configuration as key paths (`tcp.idle_timeout`, `route.rules[0].action`):
//! the values in force with defaults filled in, lookups, edits that keep the
//! file's comments and layout, and the differences between two
//! configurations. Only TOML is checked here; `Config::check` validates.

use std::{fmt, fmt::Write as _, str::FromStr};

use serde::{Deserialize, Serialize};
use toml_edit::{Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, TableLike, Value};

/// One step of a key path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    Key(String),
    Index(usize),
}

/// `a.b[0].c`: bare keys (letters, digits, `_`, `-`) and array indexes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPath(Vec<Segment>);

impl KeyPath {
    #[must_use]
    pub fn segments(&self) -> &[Segment] {
        &self.0
    }

    /// The path of the first `len` segments.
    fn prefix(&self, len: usize) -> String {
        Self(self.0[..len].to_vec()).to_string()
    }
}

impl FromStr for KeyPath {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = |why: &str| {
            format!("key {s:?}: {why}; write it as tcp.idle_timeout or route.rules[0].action")
        };
        let mut segments = Vec::new();
        for part in s.split('.') {
            let (name, mut rest) = part.split_at(part.find('[').unwrap_or(part.len()));
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(bad("each part is a bare key"));
            }
            segments.push(Segment::Key(name.to_owned()));
            while let Some(after) = rest.strip_prefix('[') {
                let (index, after) = after.split_once(']').ok_or_else(|| bad("unclosed ["))?;
                if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(bad("an index is a number"));
                }
                segments.push(Segment::Index(
                    index.parse().map_err(|_| bad("index out of range"))?,
                ));
                rest = after;
            }
            if !rest.is_empty() {
                return Err(bad("text after ]"));
            }
        }
        Ok(Self(segments))
    }
}

impl fmt::Display for KeyPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, segment) in self.0.iter().enumerate() {
            match segment {
                Segment::Key(key) if i == 0 => f.write_str(key)?,
                Segment::Key(key) => write!(f, ".{key}")?,
                Segment::Index(index) => write!(f, "[{index}]")?,
            }
        }
        Ok(())
    }
}

/// Keys that have no default; a lookup says they are unset rather than
/// unknown.
const NO_DEFAULT: [&str; 6] = [
    "listen",
    "method",
    "psk",
    "psk_file",
    "control.socket",
    "route.cache_dir",
];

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
    /// `value` in force at the table key `path` instead of the
    /// configuration's: neither it nor a section holding it is a default
    /// any more. Nothing happens where a section is not a table.
    pub fn overlay(&mut self, path: &[&str], value: toml::Value) {
        let Some((last, sections)) = path.split_last() else {
            return;
        };
        let mut table = &mut self.config;
        for section in sections {
            let Some(toml::Value::Table(inner)) = table.get_mut(*section) else {
                return;
            };
            table = inner;
        }
        table.insert((*last).to_owned(), value);
        self.defaults
            .retain(|key| !(1..=path.len()).any(|n| *key == path[..n].join(".")));
    }
}

/// The values of configuration text; `psk` masked unless `reveal`.
///
/// # Errors
/// The text is not TOML.
pub fn effective(text: &str, reveal: bool) -> Result<Effective, String> {
    let mut config: toml::Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
    if !reveal && let Some(toml::Value::String(psk)) = config.get_mut("psk") {
        *psk = mask_psk(psk);
    }
    let mut defaults = Vec::new();
    fill(&mut config, crate::config::defaults()?, "", &mut defaults);
    Ok(Effective { config, defaults })
}

/// A PSK as it is shown: the first 32 bits of the SHA-256 of its text,
/// enough to tell two keys apart and nothing more.
#[must_use]
pub fn mask_psk(psk: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, psk.trim().as_bytes());
    digest.as_ref()[..4]
        .iter()
        .fold("<hidden sha256:".to_owned(), |mut text, b| {
            let _ = write!(text, "{b:02x}");
            text
        })
        + ">"
}

fn fill(table: &mut toml::Table, defaults: toml::Table, prefix: &str, filled: &mut Vec<String>) {
    for (key, default) in defaults {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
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
pub fn get<'a>(table: &'a toml::Table, key: &KeyPath) -> Result<&'a toml::Value, String> {
    let mut here: Option<&toml::Value> = None;
    for (depth, segment) in key.0.iter().enumerate() {
        let at = || key.prefix(depth);
        here = Some(match (here, segment) {
            (None, Segment::Key(k)) => table.get(k).ok_or_else(|| absent(table, k, key, ""))?,
            (Some(toml::Value::Table(t)), Segment::Key(k)) => {
                t.get(k).ok_or_else(|| absent(t, k, key, &at()))?
            }
            (Some(toml::Value::Array(a)), Segment::Index(i)) => a
                .get(*i)
                .ok_or_else(|| format!("{} has {} element(s), indexed from 0", at(), a.len()))?,
            (Some(toml::Value::Array(_)), Segment::Key(_)) => {
                return Err(format!("{} is an array: give an index, {}[0]", at(), at()));
            }
            (None | Some(toml::Value::Table(_)), Segment::Index(_)) => {
                return Err(format!(
                    "{} is a table, not an array",
                    display_or_top(&at())
                ));
            }
            (Some(_), _) => return Err(format!("{} is a value: nothing is under it", at())),
        });
    }
    here.ok_or_else(|| "empty key".to_owned())
}

fn display_or_top(path: &str) -> &str {
    if path.is_empty() {
        "the top level"
    } else {
        path
    }
}

fn absent(table: &toml::Table, missing: &str, key: &KeyPath, at: &str) -> String {
    let full = key.to_string();
    if NO_DEFAULT.contains(&full.as_str()) {
        return format!("{full} is not set, and has no default");
    }
    let keys: Vec<&str> = table.keys().map(String::as_str).collect();
    format!(
        "{} has no key {missing:?}; it has {}",
        display_or_top(at),
        if keys.is_empty() {
            "none".to_owned()
        } else {
            keys.join(", ")
        }
    )
}

/// One key whose value differs; `None` where a side does not have it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub key: String,
    pub from: Option<toml::Value>,
    pub to: Option<toml::Value>,
}

/// What differs from `from` to `to`, key by key, in the order of
/// `from` and then of what only `to` has. Arrays of tables (`route.rules`)
/// are compared element by element, other arrays whole.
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
    // An empty array or table against what is under it on the other side:
    // those keys tell it.
    let under = |side: &[(String, &toml::Value)], key: &str| {
        side.iter().any(|(k, _)| {
            k.strip_prefix(key)
                .is_some_and(|rest| rest.starts_with(['[', '.']))
        })
    };
    let hollow = |value: &toml::Value| match value {
        toml::Value::Array(a) => a.is_empty(),
        toml::Value::Table(t) => t.is_empty(),
        _ => false,
    };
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
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        match value {
            toml::Value::Array(a) if !a.is_empty() && a.iter().all(toml::Value::is_table) => {
                for (i, element) in a.iter().enumerate() {
                    branch(element, format!("{path}[{i}]"), out);
                }
            }
            _ => branch(value, path, out),
        }
    }
}

/// Configuration text: the values, defaults marked `# default`.
///
/// # Errors
/// The values do not make TOML; a bug.
pub fn render(effective: &Effective) -> Result<String, String> {
    let text = toml::to_string(&effective.config).map_err(|e| e.to_string())?;
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|e: toml_edit::TomlError| e.to_string())?;
    for key in &effective.defaults {
        let Ok(key) = key.parse::<KeyPath>() else {
            continue;
        };
        let Some((Segment::Key(last), parent)) = key.0.split_last() else {
            continue;
        };
        if let Ok(Some(Node::Table(t, _))) = descend(doc.as_table_mut(), parent, false)
            && let Some(Item::Value(value)) = t.get_mut(last)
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
pub fn parse_value(text: &str) -> Result<Value, String> {
    let text = text.trim();
    match text.parse::<Value>() {
        Ok(Value::Datetime(_)) => Ok(Value::from(text)),
        Ok(mut value) => {
            value.decor_mut().clear();
            Ok(value)
        }
        // The text itself stays out of the message: it may be a PSK.
        Err(e) if text.starts_with(['"', '\'', '[', '{']) && !bracketed_address(text) => {
            Err(format!(
                "not a TOML value ({}); a string that starts with \" ' [ or {{ must be quoted",
                e.message().trim_end()
            ))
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

/// A table, array or array of tables inside a document.
enum Node<'a> {
    /// A table and how it is written.
    Table(&'a mut dyn TableLike, Form),
    Array(&'a mut Array),
    Tables(&'a mut ArrayOfTables),
}

fn item_node(item: &mut Item) -> Option<Node<'_>> {
    match item {
        Item::Table(t) => Some(Node::Table(t, Form::Section)),
        Item::ArrayOfTables(a) => Some(Node::Tables(a)),
        Item::Value(v) => value_node(v),
        Item::None => None,
    }
}

fn value_node(value: &mut Value) -> Option<Node<'_>> {
    match value {
        Value::InlineTable(t) => {
            let form = if t.to_string().contains('\n') {
                Form::Lines
            } else {
                Form::Line
            };
            Some(Node::Table(t, form))
        }
        Value::Array(a) => Some(Node::Array(a)),
        _ => None,
    }
}

/// The node at `path`; `None` when part of it is missing, unless
/// `create` makes the missing tables.
fn descend<'a>(
    root: &'a mut Table,
    path: &[Segment],
    create: bool,
) -> Result<Option<Node<'a>>, String> {
    let at = |depth: usize| KeyPath(path[..depth].to_vec()).to_string();
    let mut node = Node::Table(root, Form::Section);
    for (depth, segment) in path.iter().enumerate() {
        node = match (node, segment) {
            (Node::Table(t, form), Segment::Key(k)) => {
                if !t.contains_key(k) {
                    if !create {
                        return Ok(None);
                    }
                    if let Some(Segment::Index(_)) = path.get(depth + 1) {
                        return Err(no_element(&at(depth + 1), 0));
                    }
                    let fresh = if form == Form::Section {
                        let mut table = Table::new();
                        table.set_implicit(true);
                        Item::Table(table)
                    } else {
                        Item::Value(Value::InlineTable(InlineTable::new()))
                    };
                    t.insert(k, fresh);
                }
                let Some(item) = t.get_mut(k) else {
                    return Ok(None);
                };
                item_node(item)
                    .ok_or_else(|| format!("{} is a value: nothing is under it", at(depth + 1)))?
            }
            (Node::Array(a), Segment::Index(i)) => {
                let len = a.len();
                match a.get_mut(*i) {
                    Some(v) => value_node(v).ok_or_else(|| {
                        format!("{} is a value: nothing is under it", at(depth + 1))
                    })?,
                    None if create => return Err(no_element(&at(depth), len)),
                    None => return Ok(None),
                }
            }
            (Node::Tables(a), Segment::Index(i)) => {
                let len = a.len();
                match a.get_mut(*i) {
                    Some(t) => Node::Table(t, Form::Section),
                    None if create => return Err(no_element(&at(depth), len)),
                    None => return Ok(None),
                }
            }
            (Node::Table(..), Segment::Index(_)) => {
                return Err(format!(
                    "{} is a table, not an array",
                    display_or_top(&at(depth))
                ));
            }
            (Node::Array(_) | Node::Tables(_), Segment::Key(_)) => {
                return Err(format!("{} is an array: give an index", at(depth)));
            }
        };
    }
    Ok(Some(node))
}

/// The last index of a path, past the end of the array.
fn out_of_range(at: &str, len: usize) -> String {
    if len == 0 {
        format!("{at} is empty: give index 0 to append")
    } else {
        format!("{at} has {len} element(s): give an index below {len}, or {len} to append")
    }
}

/// An index inside a path, past the end of the array: only a whole element
/// can be appended.
fn no_element(at: &str, len: usize) -> String {
    format!("{at} has {len} element(s); to add one, set {at}[{len}] whole")
}

/// `text` with `key` set to `value`, and the value as it reads back. Comments
/// and layout are kept, and a replaced value keeps its own trailing
/// comment. Missing tables are made; an index one past the end of an array
/// appends, and an array the file leaves out counts as empty, so index 0
/// makes it. An index inside the path must name an element that exists:
/// only a whole element is appended. A table given inline is written as a section where the file has
/// sections, `[[route.rules]]` included.
///
/// # Errors
/// The text is not TOML, or the path runs through a value or past the end
/// of an array.
pub fn set(text: &str, key: &KeyPath, value: Value) -> Result<(String, toml::Value), String> {
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|e: toml_edit::TomlError| e.to_string())?;
    place(doc.as_table_mut(), key, value)?;
    let text = doc.to_string();
    // The edit must read back where it was meant to land.
    let table: toml::Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
    let landed = get(&table, key)
        .map_err(|e| format!("the edit did not land ({e}); the file is left as it is"))?
        .clone();
    Ok((text, landed))
}

/// `value` at `key` in `root`, as `set` describes.
fn place(root: &mut Table, key: &KeyPath, value: Value) -> Result<(), String> {
    let (last, parent) = key.0.split_last().ok_or("empty key")?;
    // An array the file leaves out, such as `route.rules` before the first
    // rule, is empty: index 0 makes it.
    let absent_array = matches!(last, Segment::Index(_))
        && matches!(parent.last(), Some(Segment::Key(_)))
        && descend(root, parent, false)?.is_none();
    if absent_array {
        if *last != Segment::Index(0) {
            // An element missing further up is the one to name; the
            // tables this makes go with the failed edit.
            if let Some((_, above)) = parent.split_last() {
                descend(root, above, true)?;
            }
            return Err(out_of_range(&key.prefix(parent.len()), 0));
        }
        let mut array = Array::new();
        array.push(value);
        return place(root, &KeyPath(parent.to_vec()), Value::Array(array));
    }
    let node = descend(root, parent, true)?
        .ok_or_else(|| format!("{} cannot be made", key.prefix(parent.len())))?;
    let at = key.prefix(parent.len());
    match (node, last) {
        (Node::Table(t, form), Segment::Key(k)) => {
            if let Some(old) = t.get_mut(k) {
                replace(old, value);
            } else {
                t.insert(k, fresh(value, form != Form::Section));
                if form == Form::Line {
                    // One line holds no comments: laid out afresh, the
                    // space before `}` stays at the end.
                    t.fmt();
                }
            }
        }
        (Node::Array(a), Segment::Index(i)) => {
            if let Some(old) = a.get_mut(*i) {
                let decor = old.decor().clone();
                *old = value;
                *old.decor_mut() = decor;
            } else if *i == a.len() {
                a.push(value);
            } else {
                return Err(out_of_range(&at, a.len()));
            }
        }
        (Node::Tables(a), Segment::Index(i)) => {
            let Value::InlineTable(table) = value else {
                return Err(format!(
                    "each element of {at} is a table: give {{ key = value, ... }}"
                ));
            };
            let mut table = table.into_table();
            table.fmt();
            if let Some(old) = a.get_mut(*i) {
                *table.decor_mut() = old.decor().clone();
                *old = table;
            } else if *i == a.len() {
                a.push(table);
            } else {
                return Err(out_of_range(&at, a.len()));
            }
        }
        (Node::Table(..), Segment::Index(_)) => {
            return Err(format!("{} is a table, not an array", display_or_top(&at)));
        }
        (Node::Array(_) | Node::Tables(_), Segment::Key(_)) => {
            return Err(format!("{at} is an array: give an index"));
        }
    }
    Ok(())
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
            *old = fresh(value, false);
            if let Item::Table(t) = old {
                *t.decor_mut() = decor;
            }
        }
        Item::ArrayOfTables(_) | Item::None => *old = fresh(value, false),
    }
}

/// An item for `value`: in a standard table, an inline table becomes a
/// section and an array of inline tables an array of tables.
fn fresh(value: Value, inline_parent: bool) -> Item {
    if inline_parent {
        return Item::Value(value);
    }
    match value {
        Value::InlineTable(t) => {
            let mut table = t.into_table();
            table.fmt();
            Item::Table(table)
        }
        Value::Array(a) if !a.is_empty() && a.iter().all(Value::is_inline_table) => {
            let mut tables = ArrayOfTables::new();
            for element in a {
                if let Value::InlineTable(t) = element {
                    let mut table = t.into_table();
                    table.fmt();
                    tables.push(table);
                }
            }
            Item::ArrayOfTables(tables)
        }
        value => Item::Value(value),
    }
}

/// `text` without `key`; `None` when it does not set the key. Comments
/// above the key go with it.
///
/// # Errors
/// The text is not TOML, or the path runs through a value.
pub fn unset(text: &str, key: &KeyPath) -> Result<Option<String>, String> {
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|e: toml_edit::TomlError| e.to_string())?;
    let (last, parent) = key.0.split_last().ok_or("empty key")?;
    let Some(node) = descend(doc.as_table_mut(), parent, false)? else {
        return Ok(None);
    };
    let at = key.prefix(parent.len());
    let removed = match (node, last) {
        (Node::Table(t, form), Segment::Key(k)) => {
            let removed = t.remove(k).is_some();
            if removed && form == Form::Line {
                t.fmt();
            }
            removed
        }
        (Node::Array(a), Segment::Index(i)) => {
            let present = *i < a.len();
            if present {
                let removed = a.remove(*i);
                // The new first element takes the space after `[`.
                if *i == 0
                    && let Some(first) = a.get_mut(0)
                {
                    let suffix = first.decor().suffix().cloned();
                    let decor = first.decor_mut();
                    decor.clear();
                    if let Some(prefix) = removed.decor().prefix() {
                        decor.set_prefix(prefix.clone());
                    }
                    if let Some(suffix) = suffix {
                        decor.set_suffix(suffix);
                    }
                }
            }
            present
        }
        (Node::Tables(a), Segment::Index(i)) => {
            let present = *i < a.len();
            if present {
                a.remove(*i);
            }
            present
        }
        (Node::Table(..), Segment::Index(_)) => {
            return Err(format!("{} is a table, not an array", display_or_top(&at)));
        }
        (Node::Array(_) | Node::Tables(_), Segment::Key(_)) => {
            return Err(format!("{at} is an array: give an index"));
        }
    };
    Ok(removed.then(|| doc.to_string()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn key(text: &str) -> KeyPath {
        text.parse().unwrap()
    }

    fn table(text: &str) -> toml::Table {
        text.parse().unwrap()
    }

    #[test]
    fn key_paths_parse_and_print() {
        for text in [
            "psk",
            "tcp.idle_timeout",
            "route.rules[0].action",
            "a[1][22].b-c_d",
        ] {
            assert_eq!(key(text).to_string(), text);
        }
        assert_eq!(
            key("route.rules[2]").segments(),
            [
                Segment::Key("route".into()),
                Segment::Key("rules".into()),
                Segment::Index(2)
            ]
        );
        for bad in [
            "", ".", "a..b", "a.", "[0]", "a[", "a[]", "a[x]", "a[-1]", "a[0]b", "a b", "a.\"b\"",
        ] {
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
            Some(mask_psk("AAAAAAAAAAAAAAAAAAAAAA==").as_str())
        );
        assert!(mask_psk("x").starts_with("<hidden sha256:") && mask_psk("x").len() == 24);
        assert_ne!(mask_psk("x"), mask_psk("y"));
        assert_eq!(
            mask_psk(" x\n"),
            mask_psk("x"),
            "as the key is read: trimmed"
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
        assert!(values.defaults.contains(&"route.final".to_owned()));
        assert!(!values.defaults.contains(&"tcp.idle_timeout".to_owned()));
        assert!(!values.defaults.iter().any(|k| k == "tcp" || k == "listen"));
        // A section the file leaves out is a default as a whole.
        assert!(values.defaults.contains(&"dns".to_owned()));
        // A value put in force over it: neither it nor its section is.
        let mut overlaid = values.clone();
        overlaid.overlay(&["log", "level"], "warn".into());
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
        overlaid.overlay(&["psk", "x"], 1.into());
        overlaid.overlay(&[], 1.into());
        assert_eq!(overlaid.config["psk"], values.config["psk"]);
        let revealed = effective(MINIMAL, true).unwrap();
        assert_eq!(
            revealed.config["psk"].as_str(),
            Some("AAAAAAAAAAAAAAAAAAAAAA==")
        );
        // Sections set to something else are left for validation to refuse.
        let odd = effective("tcp = 1\n", false).unwrap();
        assert_eq!(odd.config["tcp"].as_integer(), Some(1));
        assert!(effective("a = ", false).is_err());
    }

    #[test]
    fn lookups_say_what_is_there_instead() {
        let values = effective(
            &format!("{MINIMAL}[[route.rules]]\naction = \"sniff\"\n"),
            false,
        )
        .unwrap()
        .config;
        let err = |text: &str| get(&values, &key(text)).unwrap_err();
        assert_eq!(
            get(&values, &key("route.rules[0].action"))
                .unwrap()
                .as_str(),
            Some("sniff")
        );
        assert!(err("tcp.nope").starts_with("tcp has no key \"nope\"; it has connect_timeout,"));
        assert!(err("nope").starts_with("the top level has no key"));
        assert_eq!(
            err("control.socket"),
            "control.socket is not set, and has no default"
        );
        assert_eq!(err("psk_file"), "psk_file is not set, and has no default");
        assert_eq!(
            err("route.rules[1]"),
            "route.rules has 1 element(s), indexed from 0"
        );
        assert!(err("route.rules.action").starts_with("route.rules is an array"));
        assert_eq!(err("tcp[0]"), "tcp is a table, not an array");
        assert_eq!(err("method.x"), "method is a value: nothing is under it");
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
        assert!(!parse_value("\"secret").unwrap_err().contains("secret"));
        // What starts as TOML must be TOML: no quotes or comments in strings.
        for bad in ["\"5m\" # moved", "\"x", "'x", "[1,", "{ a = }", "[::1"] {
            assert!(
                parse_value(bad)
                    .unwrap_err()
                    .starts_with("not a TOML value ("),
                "{bad}"
            );
        }
    }

    #[test]
    fn set_keeps_comments_and_the_layout() {
        let text = "# top\nmethod = \"m\"\nlisten = [\"[::]:8388\"]\n\n[tcp] # timeouts\n# idle\nidle_timeout = \"5m\" # clients\n\n\
                    # sniff first\n[[route.rules]]\naction = \"sniff\"\n";
        let set_ = |text: &str, k: &str, v: &str| set(text, &key(k), parse_value(v).unwrap());
        // A replaced value keeps its comments.
        let (out, landed) = set_(text, "tcp.idle_timeout", "10m").unwrap();
        assert_eq!(out, text.replace("\"5m\"", "\"10m\""));
        assert_eq!(landed.as_str(), Some("10m"));
        // A new key goes into its table; a new table at the end.
        let (out, _) = set_(text, "tcp.keepalive", "0").unwrap();
        assert!(
            out.contains("idle_timeout = \"5m\" # clients\nkeepalive = 0\n"),
            "{out}"
        );
        let (out, _) = set_(text, "log.level", "debug").unwrap();
        assert!(
            out.ends_with("action = \"sniff\"\n\n[log]\nlevel = \"debug\"\n"),
            "{out}"
        );
        // Arrays of tables: replace in place under the same comments, or
        // append one past the end; an inline table becomes a section.
        let (out, _) = set_(text, "route.rules[0]", "{ action = \"reject\", port = 25 }").unwrap();
        assert!(
            out.ends_with("# sniff first\n[[route.rules]]\naction = \"reject\"\nport = 25\n"),
            "{out}"
        );
        let (out, _) = set_(text, "route.rules[1]", "{ action = \"reject\" }").unwrap();
        assert!(
            out.ends_with("action = \"sniff\"\n\n[[route.rules]]\naction = \"reject\"\n"),
            "{out}"
        );
        assert!(
            set_(text, "route.rules[2]", "{}")
                .unwrap_err()
                .contains("give an index below 1, or 1 to append")
        );
        assert!(
            set_(text, "route.rules[0]", "1")
                .unwrap_err()
                .contains("is a table")
        );
        let (out, _) = set_(text, "route.rules[0].port", "[25, 465]").unwrap();
        assert!(
            out.ends_with("action = \"sniff\"\nport = [25, 465]\n"),
            "{out}"
        );
        // Elements of a plain array.
        let (out, _) = set_(text, "listen[1]", "127.0.0.1:1").unwrap();
        assert!(
            out.contains("listen = [\"[::]:8388\", \"127.0.0.1:1\"]\n"),
            "{out}"
        );
        let (out, _) = set_(text, "listen[0]", "127.0.0.1:1").unwrap();
        assert!(out.contains("listen = [\"127.0.0.1:1\"]\n"), "{out}");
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
            set_(text, "listen.x", "1").unwrap_err(),
            "listen is an array: give an index"
        );
        assert_eq!(
            set_(text, "tcp[0]", "1").unwrap_err(),
            "tcp is a table, not an array"
        );
        assert!(set_("a = ", "a", "1").is_err());
    }

    #[test]
    fn set_makes_an_array_the_file_leaves_out() {
        let set_ = |text: &str, k: &str, v: &str| set(text, &key(k), parse_value(v).unwrap());
        let rule = "{ action = \"reject\", port = 25 }";
        let (out, landed) = set_("method = \"m\"\n", "route.rules[0]", rule).unwrap();
        assert_eq!(
            out,
            "method = \"m\"\n\n[[route.rules]]\naction = \"reject\"\nport = 25\n"
        );
        assert_eq!(landed["action"].as_str(), Some("reject"));
        let (out, _) = set_("[route]\nfinal = \"block\"\n", "route.rules[0]", rule).unwrap();
        assert_eq!(
            out,
            "[route]\nfinal = \"block\"\n\n[[route.rules]]\naction = \"reject\"\nport = 25\n"
        );
        let (out, _) = set_("method = \"m\"\n", "listen[0]", "127.0.0.1:1").unwrap();
        assert_eq!(out, "method = \"m\"\nlisten = [\"127.0.0.1:1\"]\n");
        let (out, _) = set_("route = { final = \"block\" }\n", "route.rules[0]", rule).unwrap();
        assert_eq!(
            out,
            "route = { final = \"block\", rules = [{ action = \"reject\", port = 25 }] }\n"
        );
        let (out, _) = set_("[route]\nrules = []\n", "route.rules[0]", rule).unwrap();
        assert_eq!(
            out,
            "[route]\nrules = [{ action = \"reject\", port = 25 }]\n"
        );
        assert_eq!(
            set_("", "route.rules[1]", rule).unwrap_err(),
            "route.rules is empty: give index 0 to append"
        );
        assert_eq!(
            set_("", "route.rules[0].action", "reject").unwrap_err(),
            "route.rules has 0 element(s); to add one, set route.rules[0] whole"
        );
        assert_eq!(
            set_(
                "[[route.rules]]\naction = \"sniff\"\n",
                "route.rules[1].action",
                "reject"
            )
            .unwrap_err(),
            "route.rules has 1 element(s); to add one, set route.rules[1] whole"
        );
        assert_eq!(
            set_(
                "[[route.rules]]\naction = \"sniff\"\n",
                "route.rules[2].domain[1]",
                "x"
            )
            .unwrap_err(),
            "route.rules has 1 element(s); to add one, set route.rules[1] whole"
        );
        assert_eq!(
            set_("[[route.rules]]\n", "route.rules[0].domain[1]", "x").unwrap_err(),
            "route.rules[0].domain is empty: give index 0 to append"
        );
        assert_eq!(
            set_("listen = [\"a\"]\n", "listen[1].x", "1").unwrap_err(),
            "listen has 1 element(s); to add one, set listen[1] whole"
        );
    }

    #[test]
    fn unset_removes_keys_and_elements() {
        let text = "listen = [\"a\", \"b\"]\n[tcp]\n# idle\nidle_timeout = \"5m\"\nkeepalive = 0\n\
                    [[route.rules]]\naction = \"sniff\"\n[[route.rules]]\naction = \"reject\"\n";
        let unset_ = |k: &str| unset(text, &key(k));
        assert_eq!(
            unset_("tcp.idle_timeout").unwrap().unwrap(),
            text.replace("# idle\nidle_timeout = \"5m\"\n", "")
        );
        assert_eq!(
            unset_("listen[0]").unwrap().unwrap(),
            text.replace("[\"a\", \"b\"]", "[\"b\"]")
        );
        assert_eq!(
            unset_("route.rules[0]").unwrap().unwrap(),
            text.replace("[[route.rules]]\naction = \"sniff\"\n", "")
        );
        assert_eq!(
            unset_("tcp").unwrap().unwrap(),
            "listen = [\"a\", \"b\"]\n[[route.rules]]\naction = \"sniff\"\n[[route.rules]]\naction = \"reject\"\n"
        );
        for absent in [
            "tcp.fast_open",
            "dns.servers",
            "dns",
            "listen[2]",
            "route.rules[2]",
            "route.rules[5].action",
            "listen[2].x",
        ] {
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
        // the comma before the removed pair goes with it, as in arrays.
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
        assert!(unset_("route.rules.action").is_err());
    }

    #[test]
    fn diff_goes_key_by_key_and_element_by_element() {
        let from = table("a = 1\nlist = [1, 2]\n[t]\nb = \"x\"\n[[r]]\nc = 1\n[[r]]\nc = 2\n");
        let to = table("a = 1\nlist = [1, 3]\n[t]\nb = \"y\"\nnew = true\n[[r]]\nc = 1\n");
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
                ("r[1].c".into(), some("2"), None),
                ("t.b".into(), some("\"x\""), some("\"y\"")),
                ("t.new".into(), None, some("true")),
            ]
        );
        assert_eq!(diff(&from, &from), []);
        // The first rule against none: its keys, not the empty array.
        let none = table("[route]\nrules = []\n");
        let one = table("[[route.rules]]\naction = \"sniff\"\n");
        let keys = |changes: Vec<Change>| changes.into_iter().map(|c| c.key).collect::<Vec<_>>();
        assert_eq!(keys(diff(&none, &one)), ["route.rules[0].action"]);
        assert_eq!(keys(diff(&one, &none)), ["route.rules[0].action"]);
        assert_eq!(
            keys(diff(&none, &table("[route]\nrules = [1]\n"))),
            ["route.rules"]
        );
        // Elements with no keys still show.
        let blank = table("[[route.rules]]\n");
        assert_eq!(keys(diff(&none, &blank)), ["route.rules[0]"]);
        assert_eq!(keys(diff(&blank, &none)), ["route.rules[0]"]);
        assert_eq!(keys(diff(&table("[t]\n"), &table(""))), ["t"]);
        assert_eq!(keys(diff(&blank, &one)), ["route.rules[0].action"]);
        assert_eq!(keys(diff(&one, &blank)), ["route.rules[0].action"]);
        assert_eq!(keys(diff(&table("[t]\n"), &table("[t]\na = 1\n"))), ["t.a"]);
        assert_eq!(
            keys(diff(&table("t = 1\n"), &table("[t]\na = 1\n"))),
            ["t", "t.a"]
        );
        // Only an empty array gives way to the elements.
        let plain = table("[route]\nrules = [1]\n");
        assert_eq!(
            keys(diff(&plain, &one)),
            ["route.rules", "route.rules[0].action"]
        );
        assert_eq!(
            keys(diff(&one, &plain)),
            ["route.rules[0].action", "route.rules"]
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
            text.contains("\n[route]\nblock_private = true # default\n"),
            "{text}"
        );
        // What it prints reads back as the same values.
        let again: toml::Table = text.parse().unwrap();
        assert_eq!(again, effective(MINIMAL, false).unwrap().config);
    }
}
