//! Configuration text edited in place: comments and layout stay.

use std::path::Path;

use toml_edit::{Decor, DocumentMut, InlineTable, Item, RawString, Table, TableLike, Value};

use super::{Effective, Error, KeyPath, get, masked_value};
use crate::config::{self, TomlError, from_toml};

/// Configuration text: the values, defaults marked `# default`.
///
/// # Errors
/// The values do not make TOML; a bug.
pub fn render(effective: &Effective) -> Result<String, Error> {
    let mut doc = document(&toml::to_string(&effective.config)?)?;
    for key in &effective.defaults {
        if let Ok(key) = key.parse::<KeyPath>()
            && let Ok(Some(holder)) = find(doc.as_table_mut(), &key)
            && let Some(Item::Value(value)) = holder.into_table().get_mut(key.name())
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

/// A table in a document.
enum Holder<'a> {
    /// `[name]`, or the document itself.
    Section(&'a mut Table),
    /// `{ ... }`.
    Inline(&'a mut InlineTable),
}

impl<'a> Holder<'a> {
    /// The table `item`, at `path`; an error if it is something else.
    fn new(item: &'a mut Item, path: &str) -> Result<Self, Error> {
        match item {
            Item::Table(table) => Ok(Self::Section(table)),
            Item::Value(Value::InlineTable(table)) => Ok(Self::Inline(table)),
            _ => Err(Error::NotATable(path.to_owned())),
        }
    }

    fn into_table(self) -> &'a mut dyn TableLike {
        match self {
            Self::Section(table) => table,
            Self::Inline(table) => table,
        }
    }

    /// An empty table to go in this one, written the same way.
    fn empty_table(&self) -> Item {
        match self {
            Self::Section(_) => {
                let mut table = Table::new();
                table.set_implicit(true);
                Item::Table(table)
            }
            Self::Inline(_) => Item::Value(Value::InlineTable(InlineTable::new())),
        }
    }

    /// Adds a key the table does not have.
    fn insert(self, name: &str, value: Value) {
        match self {
            Self::Section(table) => {
                table.insert(name, section(value));
            }
            Self::Inline(table) if has_lines(table) => insert_line(table, name, value),
            Self::Inline(table) => {
                // One line holds no comments: laid out afresh. The space in
                // an empty `{ }` would follow that of the first key.
                if table.is_empty() {
                    table.set_trailing("");
                }
                table.insert(name, value);
                table.fmt();
            }
        }
    }

    /// Whether the table had the key. It is gone, or if that is a table
    /// written in parts, the first of these is.
    fn remove(self, name: &str) -> bool {
        match self {
            Self::Section(table) => remove_first(table, name),
            Self::Inline(table) if !table.contains_key(name) => false,
            Self::Inline(table) if has_lines(table) => {
                remove_line(table, name);
                true
            }
            Self::Inline(table) => {
                table.remove(name);
                table.fmt();
                true
            }
        }
    }
}

/// [`Holder::remove`] for a section.
fn remove_first(table: &mut Table, name: &str) -> bool {
    if let Some((parts, first)) = first_part(table, name) {
        return remove_first(parts, &first);
    }
    match table.get_mut(name) {
        Some(Item::ArrayOfTables(sections)) => {
            sections.remove(0);
            true
        }
        _ => table.remove(name).is_some(),
    }
}

/// Of a table written in parts, the table and its first part: one written key
/// by key has its keys, and a section those within it, which may stand
/// anywhere in the file. An array of sections has those of its first.
fn first_part<'a>(table: &'a mut Table, name: &str) -> Option<(&'a mut Table, String)> {
    let parts = match table.get_mut(name)? {
        Item::ArrayOfTables(sections) => sections.get_mut(0)?,
        item => item.as_table_mut()?,
    };
    let dotted = parts.is_dotted();
    let apart = |item: &Item| match item {
        Item::Table(inner) => dotted || !inner.is_dotted() || has_sections(inner),
        Item::ArrayOfTables(_) => true,
        _ => dotted,
    };
    let first = parts.iter().find(|(_, item)| apart(item))?.0.to_owned();
    Some((parts, first))
}

/// Whether `table`, written key by key, has sections too.
fn has_sections(table: &Table) -> bool {
    table.iter().any(|(_, item)| match item {
        Item::Table(inner) => !inner.is_dotted() || has_sections(inner),
        Item::ArrayOfTables(_) => true,
        _ => false,
    })
}

// An inline table over several lines (TOML 1.1) keeps its layout, in which its
// comments are. toml_edit holds the text around a pair in three places: before
// the key, all from the comma before it on, so the comment that ends the line
// of the pair before too; after the value, up to its comma; and after the last
// comma. No valid configuration has a dotted key in one, so those are not
// followed to where their text is.

fn has_lines(table: &InlineTable) -> bool {
    table.to_string().contains('\n')
}

/// The text before a key.
fn lead(table: &InlineTable, name: &str) -> String {
    let lead = table.key(name).and_then(|key| key.leaf_decor().prefix());
    lead.and_then(RawString::as_str).unwrap_or(" ").to_owned()
}

fn set_lead(table: &mut InlineTable, name: &str, lead: String) {
    if let Some(mut key) = table.key_mut(name) {
        key.leaf_decor_mut().set_prefix(lead);
    }
}

/// Takes out the text between the last pair, with its comma, and the brace.
fn take_end(table: &mut InlineTable) -> String {
    let mut end = String::new();
    if !table.trailing_comma()
        && let Some((_, last)) = table.iter_mut().last()
    {
        let decor = last.decor_mut();
        end.push_str(decor.suffix().and_then(RawString::as_str).unwrap_or(""));
        decor.set_suffix("");
    }
    end.push_str(table.trailing().as_str().unwrap_or(""));
    table.set_trailing("");
    end
}

/// Adds a pair at the end: on a line of its own if that is where the brace is,
/// or the last pair.
fn insert_line(table: &mut InlineTable, name: &str, mut value: Value) {
    let end = take_end(table);
    let leads: Vec<_> = table.iter().map(|(name, _)| lead(table, name)).collect();
    let on_a_line = end.contains('\n') || leads.last().is_none_or(|lead| lead.contains('\n'));
    let (lead, end) = if on_a_line {
        // Indented as the pairs before; what ends the last one's line stays.
        let indented = leads.iter().rev().find_map(|lead| lead.rsplit_once('\n'));
        let indent = indented.map_or("  ", |(_, indent)| indent);
        let (comment, end) = end.split_at(end.find('\n').unwrap_or(0));
        (format!("{comment}\n{indent}"), end)
    } else {
        (" ".to_owned(), &*end)
    };
    *value.decor_mut() = Decor::new(" ", "");
    table.insert(name, value);
    set_lead(table, name, lead);
    table.set_trailing(end);
}

/// Removes a pair with its comments: those above it, but for what a blank line
/// sets apart, and the one that ends its line, unless another pair is on it.
fn remove_line(table: &mut InlineTable, name: &str) {
    let before = lead(table, name);
    let names: Vec<_> = table.iter().map(|(name, _)| name.to_owned()).collect();
    let at = names.iter().position(|n| n == name);
    let next = at.and_then(|at| names.get(at + 1));
    let after = match next {
        Some(next) => lead(table, next),
        None => take_end(table),
    };
    table.remove(name);
    let joined = match (before.split_once('\n'), after.split_once('\n')) {
        (Some((line, above)), after) => {
            // The next pair takes its place on the line, or the brace a line.
            let indent = above.rsplit_once('\n').map_or(above, |(_, indent)| indent);
            let below = match (after, next) {
                (Some((_, below)), _) => below,
                (None, Some(_)) => indent,
                (None, None) => "",
            };
            let ends = below.starts_with('\n') || (below.is_empty() && next.is_none());
            format!("{line}\n{}{below}", fitted(set_apart(above), ends))
        }
        (None, Some((_, below))) if at == Some(0) => format!("\n{below}"),
        (None, _) => after,
    };
    if let Some(next) = next {
        set_lead(table, next, joined);
    } else {
        table.set_trailing(joined);
    }
}

/// The comments in `above`, the lines before a key, that are not about it: a
/// blank line follows them.
fn set_apart(above: &str) -> &str {
    let mut end = 0;
    let mut at = 0;
    for line in above.split_inclusive('\n') {
        at += line.len();
        if line.ends_with('\n') && line.trim().is_empty() {
            end = at;
        }
    }
    let apart = &above[..end];
    if apart.contains('#') { apart } else { "" }
}

/// What was [`set_apart`], without its blank line if it `ends` what it is in or
/// another blank line follows.
fn fitted(apart: &str, ends: bool) -> String {
    if ends && !apart.is_empty() {
        format!("{}\n", apart.trim_end())
    } else {
        apart.to_owned()
    }
}

/// The table that holds `key`; `None` when the document lacks it.
fn find<'a>(root: &'a mut Table, key: &KeyPath) -> Result<Option<Holder<'a>>, Error> {
    let mut holder = Holder::Section(root);
    for (name, path) in key.tables() {
        let Some(item) = holder.into_table().get_mut(name) else {
            return Ok(None);
        };
        holder = Holder::new(item, path)?;
    }
    Ok(Some(holder))
}

/// The table that holds `key`, made with those on the way to it where missing.
fn find_or_make<'a>(root: &'a mut Table, key: &KeyPath) -> Result<Holder<'a>, Error> {
    let mut holder = Holder::Section(root);
    for (name, path) in key.tables() {
        let empty = holder.empty_table();
        holder = Holder::new(holder.into_table().entry(name).or_insert(empty), path)?;
    }
    Ok(holder)
}

/// The byte order mark some editors start a file with.
const BOM: char = '\u{feff}';

/// `text` parsed, its line ends as LF: the parser keeps the CR of some lines
/// only. [`written`] puts them back.
fn document(text: &str) -> Result<DocumentMut, Error> {
    let text = text.replace("\r\n", "\n");
    text.parse()
        .map_err(|e: toml_edit::TomlError| TomlError::new(&text, e.span(), e.message()).into())
}

/// `text` with `key` set to `value`, and the value as it reads back, masked
/// as by [`super::effective`]. Comments and layout are kept, the comment
/// trailing a replaced value included; those inside it go with it. Missing
/// tables are made. A table given inline is written as a section where the
/// file has sections.
///
/// # Errors
/// The text is not TOML, or the path runs through a value.
pub fn set(
    text: &str,
    base: &Path,
    key: &KeyPath,
    value: Value,
) -> Result<(String, toml::Value), Error> {
    let mut doc = document(text)?;
    if let Some(holder) = find(doc.as_table_mut(), key)?
        && let Some(old) = holder.into_table().get_mut(key.name())
    {
        replace(old, value);
    } else {
        find_or_make(doc.as_table_mut(), key)?.insert(key.name(), value);
    }
    let text = written(doc.to_string(), text);
    // The edit must read back where it was meant to land.
    let table = from_toml(&text)?;
    let landed = get(&table, key).map_err(|e| Error::NotLanded(Box::new(e)))?;
    let defaults = config::defaults()?;
    let default = get(&defaults, key).ok();
    let shown = masked_value(landed.clone(), default, key.as_str(), base);
    Ok((text, shown))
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
            *old = section(value);
            if let Item::Table(t) = old {
                *t.decor_mut() = decor;
            }
        }
        Item::ArrayOfTables(_) | Item::None => *old = section(value),
    }
}

/// An item for `value` in a section: an inline table becomes a section too.
fn section(value: Value) -> Item {
    match value {
        Value::InlineTable(t) => {
            let mut table = t.into_table();
            table.fmt();
            Item::Table(table)
        }
        value => Item::Value(value),
    }
}

/// `text` without `key`; `None` when it does not set the key. Comments
/// above the key go with it, but for what a blank line sets apart.
///
/// # Errors
/// The text is not TOML, or the path runs through a value.
pub fn unset(text: &str, key: &KeyPath) -> Result<Option<String>, Error> {
    let mut new = None;
    while let Some(less) = remove(new.as_deref().unwrap_or(text), key)? {
        new = Some(less);
    }
    Ok(new.map(|new| written(new, text)))
}

/// `text` without `key`, or as [`Holder::remove`] leaves it.
fn remove(text: &str, key: &KeyPath) -> Result<Option<String>, Error> {
    let mut doc = document(text)?;
    let apart = match find(doc.as_table_mut(), key)? {
        Some(Holder::Section(table)) => mark_set_apart(table, key.name()),
        _ => None,
    };
    let marked = doc.to_string();
    let removed = find(doc.as_table_mut(), key)?.is_some_and(|table| table.remove(key.name()));
    if !removed {
        return Ok(None);
    }
    let mut new = doc.to_string();
    if let Some(apart) = apart
        && let Some((above, _)) = marked.split_once(MARK)
    {
        // The text before it is the same as without the key.
        let at = above.len() - apart.len();
        let below = &new[at..];
        let ends = below.is_empty() || below.starts_with('\n');
        new.insert_str(at, &fitted(&apart, ends));
    }
    Ok(Some(new))
}

/// Stands in no TOML text.
const MARK: char = '\0';

/// Puts [`MARK`] in place of the comments above `name` that go with it, after
/// those that stay, and returns these; `None` if there are none.
fn mark_set_apart(table: &mut Table, name: &str) -> Option<String> {
    let mark = |decor: &mut Decor| {
        let apart = set_apart(decor.prefix()?.as_str()?).to_owned();
        decor.set_prefix(format!("{apart}{MARK}"));
        (!apart.is_empty()).then_some(apart)
    };
    if let Some((parts, first)) = first_part(table, name) {
        return mark_set_apart(parts, &first);
    }
    match table.get_mut(name)? {
        Item::Table(section) => mark(section.decor_mut()),
        Item::ArrayOfTables(sections) => mark(sections.get_mut(0)?.decor_mut()),
        _ => mark(table.key_mut(name)?.leaf_decor_mut()),
    }
}

/// `new` with the byte order mark and the line ends of `text`, which the
/// parser drops: CR LF where most lines of it end so. Without an edit, `text`.
fn written(mut new: String, text: &str) -> String {
    if new == text.trim_start_matches(BOM).replace("\r\n", "\n") {
        return text.to_owned();
    }
    let crlf = text.matches("\r\n").count();
    if crlf * 2 > text.matches('\n').count() {
        new = new.replace("\r\n", "\n").replace('\n', "\r\n");
    }
    if text.starts_with(BOM) && !new.starts_with(BOM) {
        new.insert(0, BOM);
    }
    new
}

#[cfg(test)]
mod tests {
    use super::{super::effective, *};
    use crate::mask;

    fn key(text: &str) -> KeyPath {
        text.parse().unwrap()
    }

    fn set(text: &str, key: &KeyPath, value: Value) -> Result<(String, toml::Value), Error> {
        super::set(text, Path::new("."), key, value)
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
    fn edits_keep_line_ends_and_the_byte_order_mark() {
        let text = "\u{feff}# top\nlog = { level = \"info\" }\n[tcp]\nkeepalive = 5 # s\n";
        let crlf = text.replace('\n', "\r\n");
        let edited = |text: &str| {
            let (text, _) = set(text, &key("tcp.keepalive"), parse_value("7").unwrap()).unwrap();
            let (text, _) = set(&text, &key("udp.enabled"), parse_value("true").unwrap()).unwrap();
            unset(&text, &key("log")).unwrap().unwrap()
        };
        let plain = edited(text);
        assert!(plain.starts_with(BOM), "{plain:?}");
        assert!(plain.contains("keepalive = 7 # s\n"), "{plain:?}");
        assert_eq!(edited(&crlf), plain.replace('\n', "\r\n"));
        // Most lines end so: the rest do then too.
        let more = "connect_timeout = \"5s\"\n";
        let mixed = format!("{crlf}{more}");
        let most = edited(&format!("{text}{more}")).replace('\n', "\r\n");
        assert_eq!(edited(&mixed), most);
        // Nothing to change: the text as it was.
        for text in [&crlf, &mixed] {
            let (same, _) = set(text, &key("tcp.keepalive"), parse_value("5").unwrap()).unwrap();
            assert_eq!(same, *text);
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
        // A multi-line inline table keeps its other comments.
        let multi = "tcp = { # timeouts\n  idle_timeout = \"5m\", # clients\n  keepalive = 0,\n}\n";
        assert_eq!(
            unset(multi, &key("tcp.keepalive")).unwrap().unwrap(),
            "tcp = { # timeouts\n  idle_timeout = \"5m\", # clients\n}\n"
        );
        let (out, _) = set(multi, &key("tcp.fast_open"), parse_value("5").unwrap()).unwrap();
        assert_eq!(
            out,
            "tcp = { # timeouts\n  idle_timeout = \"5m\", # clients\n  keepalive = 0,\n  fast_open = 5,\n}\n"
        );
        // A comment stays with its own pair.
        let (out, _) = set(
            "tcp = {\n  a = 1 # one\n}\n",
            &key("tcp.b"),
            parse_value("2").unwrap(),
        )
        .unwrap();
        assert_eq!(out, "tcp = {\n  a = 1, # one\n  b = 2\n}\n");
        assert_eq!(
            unset("tcp = {\n  a = 1,\n  z = 2 # two\n}\n", &key("tcp.z"))
                .unwrap()
                .unwrap(),
            "tcp = {\n  a = 1\n}\n"
        );
        // One line is laid out afresh. The space toml_edit keeps in a dotted
        // key's table stays: odd, but the values are right.
        let one = |text: &str, k: &str, v: Option<&str>| match v {
            Some(v) => set(text, &key(k), parse_value(v).unwrap()).unwrap().0,
            None => unset(text, &key(k)).unwrap().unwrap(),
        };
        assert_eq!(
            one("tcp = { x.y = 1 }\n", "tcp.z", Some("2")),
            "tcp = { x.y = 1 , z = 2 }\n"
        );
        for empty in ["{}", "{ }", "{   }"] {
            let text = format!("tcp = {empty} # kept\n");
            assert_eq!(one(&text, "tcp.z", Some("2")), "tcp = { z = 2 } # kept\n");
        }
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

    /// In an inline table over several lines, whichever way it is written,
    /// each comment stays by the pair it is about, or goes with it.
    #[test]
    fn edits_keep_the_layout_of_a_table_over_lines() {
        let lines = [
            // Lines that end with a comma, and a last one that does not.
            (
                "{ # t\n  a = 1, # a\n  b = 2, # b\n  c = 3, # c\n}",
                [
                    "{ # t\n  b = 2, # b\n  c = 3, # c\n}",
                    "{ # t\n  a = 1, # a\n  c = 3, # c\n}",
                    "{ # t\n  a = 1, # a\n  b = 2, # b\n}",
                    "{ # t\n  a = 1, # a\n  b = 2, # b\n  c = 3, # c\n  d = 4,\n}",
                ],
            ),
            (
                "{\n  a = 1, # a\n  b = 2,\n  c = 3 # c\n}",
                [
                    "{\n  b = 2,\n  c = 3 # c\n}",
                    "{\n  a = 1, # a\n  c = 3 # c\n}",
                    "{\n  a = 1, # a\n  b = 2\n}",
                    "{\n  a = 1, # a\n  b = 2,\n  c = 3, # c\n  d = 4\n}",
                ],
            ),
            // Comments on lines of their own go with the pair below.
            (
                "{\n  # a\n  a = 1,\n  # b\n  b = 2,\n  # c\n  c = 3,\n  # end\n}",
                [
                    "{\n  # b\n  b = 2,\n  # c\n  c = 3,\n  # end\n}",
                    "{\n  # a\n  a = 1,\n  # c\n  c = 3,\n  # end\n}",
                    "{\n  # a\n  a = 1,\n  # b\n  b = 2,\n  # end\n}",
                    "{\n  # a\n  a = 1,\n  # b\n  b = 2,\n  # c\n  c = 3,\n  d = 4,\n  # end\n}",
                ],
            ),
        ];
        check_edits(lines);
    }

    #[test]
    fn edits_keep_the_layout_of_lines_that_pairs_share() {
        let shared = [
            // Pairs that share a line share its comment.
            (
                "{\n  a = 1, b = 2, # both\n  c = 3 }",
                [
                    "{\n  b = 2, # both\n  c = 3 }",
                    "{\n  a = 1, # both\n  c = 3 }",
                    "{\n  a = 1, b = 2 # both\n}",
                    "{\n  a = 1, b = 2, # both\n  c = 3,\n  d = 4 }",
                ],
            ),
            // Pairs on the line of the brace.
            (
                "{ a = 1, # a\n  b = 2, c = 3, # both\n}",
                [
                    "{\n  b = 2, c = 3, # both\n}",
                    "{ a = 1, # a\n  c = 3, # both\n}",
                    "{ a = 1, # a\n  b = 2, # both\n}",
                    "{ a = 1, # a\n  b = 2, c = 3, # both\n  d = 4,\n}",
                ],
            ),
            // The lines are inside a value.
            (
                "{ a = [\n  1,\n], b = 2, c = 3 }",
                [
                    "{ b = 2, c = 3 }",
                    "{ a = [\n  1,\n], c = 3 }",
                    "{ a = [\n  1,\n], b = 2 }",
                    "{ a = [\n  1,\n], b = 2, c = 3, d = 4 }",
                ],
            ),
        ];
        check_edits(shared);
    }

    /// Each table without `a`, `b` and `c`, and with `d`.
    fn check_edits<const N: usize>(cases: [(&str, [&str; 4]); N]) {
        for (table, [no_a, no_b, no_c, with_d]) in cases {
            let text = format!("tcp = {table}\n");
            for (name, left) in [("a", no_a), ("b", no_b), ("c", no_c)] {
                let out = unset(&text, &key(&format!("tcp.{name}"))).unwrap();
                assert_eq!(out.unwrap(), format!("tcp = {left}\n"), "{text}no {name}");
            }
            let (out, _) = set(&text, &key("tcp.d"), parse_value("4").unwrap()).unwrap();
            assert_eq!(out, format!("tcp = {with_d}\n"));
        }
    }

    #[test]
    fn comments_a_blank_line_sets_apart_stay() {
        let without = |text: &str, name: &str| unset(text, &key(name)).unwrap().unwrap();
        for (text, name, left) in [
            // Of a key, a dotted one, a section, and in an inline table.
            (
                "# notes\n\n# about a\na = 1 # a\nb = 2\n",
                "a",
                "# notes\n\nb = 2\n",
            ),
            (
                "x = 1\n\n# notes\n\n# about a\n\ntcp.a = 1\ntcp.b = 2\n",
                "tcp.a",
                "x = 1\n\n# notes\n\n# about a\n\ntcp.b = 2\n",
            ),
            (
                "# notes\n\ntcp.a = 1\ntcp.b = 2\nx = 1\n",
                "tcp",
                "# notes\n\nx = 1\n",
            ),
            (
                "[log]\nx = 1\n\n# notes\n\n# about tcp\n[tcp]\na = 1\n\n[udp]\nb = 2\n",
                "tcp",
                "[log]\nx = 1\n\n# notes\n\n[udp]\nb = 2\n",
            ),
            (
                "[tcp]\n# notes\n\n# about a\na = 1\n",
                "tcp.a",
                "[tcp]\n# notes\n",
            ),
            (
                "tcp = {\n  # notes\n\n  # about a\n  a = 1,\n  b = 2,\n}\n",
                "tcp.a",
                "tcp = {\n  # notes\n\n  b = 2,\n}\n",
            ),
            (
                "tcp = {\n  a = 1, # a\n  # notes\n\n  b = 2 }\n",
                "tcp.b",
                "tcp = {\n  a = 1 # a\n  # notes\n}\n",
            ),
            // Above each key of a table written key by key.
            (
                "w = 1\ntcp.a = 1\n\n# notes\n\ntcp.b = 2\n\n# more\n\n# about c\ntcp.c = 3\nx = 1\n",
                "tcp",
                "w = 1\n\n# notes\n\n# more\n\nx = 1\n",
            ),
            // A section within one, before it and after it.
            (
                "[tcp.old]\nx = 1\n\n# about tcp\n\n[tcp]\na = 1\n\n# notes\n\n[tcp.new]\ny = 1\n\n[udp]\nb = 2\n",
                "tcp",
                "\n# about tcp\n\n# notes\n\n[udp]\nb = 2\n",
            ),
            // An array of sections, one within its first.
            (
                "k = 1\n\n# one\n\n[[a]]\nb = 1\n\n# two\n\n[a.c]\nd = 1\n\n# three\n\n[[a]]\nb = 2\n",
                "a",
                "k = 1\n\n# one\n\n# two\n\n# three\n",
            ),
            // A blank line alone goes.
            ("a = 1\n\nb = 2\nc = 3\n", "b", "a = 1\nc = 3\n"),
        ] {
            assert_eq!(without(text, name), left, "{text}");
            let [text, left] = [text, left].map(|text| text.replace('\n', "\r\n"));
            assert_eq!(without(&text, name), left, "{text}");
        }
    }

    /// Its key by key part in `[a]` would take `[a.b.c]`, above it, along.
    #[test]
    fn a_section_before_the_one_that_adds_to_its_table_goes_first() {
        for first in ["[a.b.c]", "[[a.b.c]]", "[[a.c]]"] {
            let rest = "d = 1\n\n# notes\n\n[a]\nb.e = 1\n\n# more\n\n[f]\ng = 1\n";
            let left = unset(&format!("{first}\n{rest}"), &key("a")).unwrap();
            assert_eq!(left.unwrap(), "\n# notes\n\n# more\n\n[f]\ng = 1\n");
        }
        // With no section to go first, what is in `[a]` goes with it.
        let text = "[a]\n# within\n\nb.e = 1\n[f]\ng = 1\n";
        let left = unset(text, &key("a")).unwrap().unwrap();
        assert_eq!(left, "[f]\ng = 1\n");
    }

    #[test]
    fn a_table_over_lines_can_be_emptied_and_filled_again() {
        let one = "tcp = { # t\n  a = 1, # a\n}\n";
        let none = unset(one, &key("tcp.a")).unwrap().unwrap();
        assert_eq!(none, "tcp = { # t\n}\n");
        let (out, _) = set(&none, &key("tcp.b"), parse_value("2").unwrap()).unwrap();
        assert_eq!(out, "tcp = { # t\n  b = 2\n}\n");
    }

    #[test]
    fn render_marks_defaults() {
        let values = effective("[tcp]\nidle_timeout = \"5m\"\n", Path::new("."), false).unwrap();
        let text = render(&values).unwrap();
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
        assert_eq!(again, values.config);
    }
}
